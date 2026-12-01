<template>
  <VcBlade
    title="Lab"
    subtitle="Emulator for tests and demos: put the module in a known situation, time a task, compare the UI and the agent"
    :toolbar-items="toolbar"
    :loading="loading"
    width="70%"
  >
    <VcContainer>
      <div class="sp-page">
        <VcBanner
          v-if="state?.activeScenarioId"
          variant="warning"
          icon="lucide-flask-conical"
        >
          <b>{{ activeScenario?.title }}</b> is active. Security screens show emulated facts; approved fixes change nothing real.
          <button
            type="button"
            class="sp-link"
            @click="stop"
          >
            Stop the scenario
          </button>
        </VcBanner>

        <section class="sp-panel" data-tour="lab-scenarios">
          <header class="sp-panel__header">
            <h3>Scenarios</h3>
            <span class="sp-note">Persona: Elena Novak, security officer (approvals: Tomas Berg, platform administrator)</span>
          </header>
          <div class="sp-cards">
            <article
              v-for="s in state?.scenarios ?? []"
              :key="s.id"
              class="sp-card"
              :class="{ 'sp-card--active': s.id === state?.activeScenarioId }"
            >
              <h4>{{ s.title }}</h4>
              <p>{{ s.description }}</p>
              <p>Tasks {{ s.tasks.join(", ") }}</p>
              <div class="sp-actions">
                <VcButton
                  size="sm"
                  :variant="s.id === state?.activeScenarioId ? 'outline' : 'primary'"
                  :loading="busy === s.id"
                  @click="activate(s.id)"
                  >{{ s.id === state?.activeScenarioId ? "Restart" : "Start" }}</VcButton
                >
              </div>
            </article>
          </div>
        </section>

        <section
          v-if="activeScenario"
          class="sp-panel"
        >
          <header class="sp-panel__header">
            <h3>Tasks of this scenario</h3>
            <VcInput
              v-model="iteration"
              class="sp-lab__iteration"
              label="Iteration label"
              placeholder="R1-i1"
            />
          </header>
          <div
            v-if="running"
            class="sp-lab__running"
            data-sp-ignore
          >
            <span
              ><b>{{ running.taskId }}</b> running · {{ running.clicks }} clicks · {{ elapsed }} s on {{ running.device }}</span
            >
            <VcButton
              size="sm"
              icon="lucide-flag"
              @click="finish"
              >Done</VcButton
            >
            <VcButton
              size="sm"
              variant="ghost"
              @click="cancel"
              >Cancel</VcButton
            >
          </div>
          <article
            v-for="step in activeScenario.steps"
            :key="step.taskId"
            class="sp-lab__step"
          >
            <div class="sp-lab__step-head">
              <b>{{ step.taskId }}</b> {{ step.title }}
              <span class="sp-note">budget {{ budget(step.taskId) }}</span>
            </div>
            <div class="sp-lab__paths">
              <div>
                <span class="sp-section-title">In the Backoffice</span>
                <ol>
                  <li
                    v-for="p in step.uiPath"
                    :key="p"
                  >
                    {{ p }}
                  </li>
                </ol>
                <VcButton
                  size="sm"
                  variant="secondary"
                  icon="lucide-timer"
                  :disabled="!!running"
                  data-sp-ignore
                  @click="start(step.taskId)"
                  >Time it</VcButton
                >
              </div>
              <div v-if="step.mcpPath.length">
                <span class="sp-section-title">With an agent</span>
                <p class="sp-lab__prompt">“{{ step.prompt }}”</p>
                <p class="sp-note">Tool calls: {{ step.mcpPath.join(" → ") }}</p>
                <div class="sp-actions">
                  <VcButton
                    size="sm"
                    variant="outline"
                    icon="lucide-copy"
                    data-sp-ignore
                    @click="copy(step.prompt ?? '')"
                    >Copy prompt</VcButton
                  >
                  <VcButton
                    size="sm"
                    variant="ghost"
                    data-sp-ignore
                    @click="recordAgent(step.taskId, step.mcpPath)"
                    >Record agent run</VcButton
                  >
                </div>
              </div>
            </div>
          </article>
        </section>

        <section class="sp-panel" data-tour="lab-measured">
          <header class="sp-panel__header">
            <h3>Measured</h3>
            <button
              type="button"
              class="sp-link"
              data-sp-ignore
              @click="loadMetrics"
            >
              Refresh
            </button>
          </header>
          <p
            v-if="!metrics.length"
            class="sp-empty"
          >
            Time a task to see clicks and seconds per task, iteration and device.
          </p>
          <div
            v-else
            class="sp-scroll"
          >
            <table class="sp-table">
              <thead>
                <tr>
                  <th>Task</th>
                  <th>Iteration</th>
                  <th>Channel</th>
                  <th class="num">Runs</th>
                  <th class="num">Clicks / calls</th>
                  <th class="num">Budget</th>
                  <th class="num">Seconds</th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="m in metrics"
                  :key="`${m.taskId}-${m.iteration}-${m.device}-${m.channel}`"
                >
                  <td>{{ m.taskId }}</td>
                  <td>{{ m.iteration ?? "—" }}</td>
                  <td>{{ m.channel === "mcp" ? "agent" : m.device }}</td>
                  <td class="num">{{ m.runs }}</td>
                  <td
                    class="num"
                    :class="{ 'sp-over': m.channel !== 'mcp' && m.budget && m.averageClicks > m.budget }"
                  >
                    {{ m.averageClicks }}
                  </td>
                  <td class="num">{{ m.channel === "mcp" ? "—" : m.budget }}</td>
                  <td class="num">{{ m.averageSeconds }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
import { notification, type IBladeToolbar } from "@vc-shell/framework";
import { VcBanner, VcBlade, VcButton, VcContainer, VcInput } from "@vc-shell/framework/ui";
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { api, type EmulatorState, type TaskMetric } from "../api";
import { copyText } from "../format";
import { currentTask, endTask, recordMcpRun, startTask, type RunningTask } from "../telemetry";
import { startTour } from "../tour/tour";

defineBlade({ url: "/security-lab", name: "SecurityPostureLab", isWorkspace: true, permissions: ["security-posture:manage"] });

const BUDGETS: Record<string, [number, number]> = {
  T1: [1, 2], T2: [4, 5], T3: [3, 4], T4: [3, 3], T5: [4, 5], T6: [3, 4], T7: [4, 5], T8: [3, 4], T9: [5, 6], T10: [2, 3],
};

const state = ref<EmulatorState>();
const metrics = ref<TaskMetric[]>([]);
const loading = ref(false);
const busy = ref<string>();
const iteration = ref(localStorageGet("securityPosture.iteration") ?? "R1-i1");
const running = ref<RunningTask | undefined>(currentTask());
const now = ref(Date.now());

const activeScenario = computed(() => state.value?.scenarios.find((s) => s.id === state.value?.activeScenarioId));
const elapsed = computed(() => (running.value ? Math.round((now.value - running.value.startedAt) / 1000) : 0));

function localStorageGet(key: string) {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function budget(taskId: string) {
  const b = BUDGETS[taskId];
  return b ? `${b[0]} clicks desktop, ${b[1]} phone` : "—";
}

async function load() {
  loading.value = true;
  try {
    state.value = await api.emulator();
    await loadMetrics();
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    loading.value = false;
  }
}

async function loadMetrics() {
  metrics.value = await api.uxMetrics().catch(() => []);
}

async function activate(id: string) {
  busy.value = id;
  try {
    const a = await api.activateScenario(id);
    notification.success(`Scenario started: score ${a.score}, ${a.openedFindings} findings opened, ${a.regressedFindings} regressed.`);
    await load();
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    busy.value = undefined;
  }
}

async function stop() {
  await api.deactivateScenario();
  notification.success("Scenario stopped. Security screens show this installation again.");
  await load();
}

function start(taskId: string) {
  try {
    localStorage.setItem("securityPosture.iteration", iteration.value);
  } catch {
    // not remembered
  }
  running.value = startTask(taskId, iteration.value, state.value?.activeScenarioId);
  notification(`Timing ${taskId}: do the task from the Backoffice home, then press Done here.`);
}

async function finish() {
  const task = await endTask();
  running.value = undefined;
  if (task) notification.success(`${task.taskId}: ${task.clicks} clicks in ${Math.round((Date.now() - task.startedAt) / 1000)} s.`);
  await loadMetrics();
}

function cancel() {
  try {
    sessionStorage.removeItem("securityPosture.task");
  } catch {
    // nothing stored
  }
  running.value = undefined;
}

async function copy(prompt: string) {
  if (await copyText(prompt)) notification.success("Prompt copied.");
}

async function recordAgent(taskId: string, tools: string[]) {
  await recordMcpRun(taskId, iteration.value, state.value?.activeScenarioId, 1, tools);
  notification.success(`Agent run recorded: 1 prompt, ${tools.length} tool calls.`);
  await loadMetrics();
}

const toolbar: IBladeToolbar[] = [
  { id: "refresh", title: "Refresh", icon: "lucide-refresh-cw", clickHandler: load },
  { id: "tour", title: "Demo tour", icon: "lucide-presentation", clickHandler: () => startTour() },
];

function onTask(event: Event) {
  running.value = (event as CustomEvent<RunningTask | undefined>).detail;
}

let ticker: number | undefined;
onMounted(() => {
  load();
  window.addEventListener("security-posture:task", onTask);
  ticker = window.setInterval(() => (now.value = Date.now()), 1000);
});
onBeforeUnmount(() => {
  window.removeEventListener("security-posture:task", onTask);
  window.clearInterval(ticker);
});
</script>

<style lang="scss">
@use "../styles/shared";

.sp-lab {
  &__iteration {
    max-width: 180px;
  }

  &__running {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
    padding: 10px 12px;
    border-radius: 10px;
    background: var(--color-warning-50, #fff7e5);
    border: 1px solid var(--color-warning-300, #ffc773);
    font-size: 13px;
  }

  &__step {
    padding: 12px 0;
    border-bottom: 1px solid var(--border-default, #ebebeb);
    display: flex;
    flex-direction: column;
    gap: 8px;

    &:last-child {
      border-bottom: 0;
    }
  }

  &__step-head {
    display: flex;
    gap: 8px;
    align-items: baseline;
    flex-wrap: wrap;
  }

  &__paths {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 16px;
    font-size: 13px;

    @media (max-width: 700px) {
      grid-template-columns: minmax(0, 1fr);
    }

    ol {
      margin: 6px 0 8px;
      padding-inline-start: 18px;
    }
  }

  &__prompt {
    margin: 6px 0;
    font-style: italic;
  }
}

.sp-over {
  color: var(--color-danger-600, #ed2020);
  font-weight: 700;
}
</style>
