<template>
  <VcBlade
:title="t('SECURITY_POSTURE.LAB.TITLE')"
    :subtitle="t('SECURITY_POSTURE.LAB.SUBTITLE')"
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
          {{ around("SECURITY_POSTURE.LAB.ACTIVE_BANNER", "scenario")[0] }}<b>{{ activeScenario?.title }}</b>{{ around("SECURITY_POSTURE.LAB.ACTIVE_BANNER", "scenario")[1] }}
          <button
            type="button"
            class="sp-link"
            @click="stop"
          >
            {{ t("SECURITY_POSTURE.LAB.STOP_SCENARIO") }}
          </button>
        </VcBanner>

        <section class="sp-panel" data-tour="lab-scenarios">
          <header class="sp-panel__header">
            <h3>{{ t("SECURITY_POSTURE.LAB.SCENARIOS") }}</h3>
            <span class="sp-note">{{ t("SECURITY_POSTURE.LAB.PERSONA") }}</span>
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
              <p>{{ t("SECURITY_POSTURE.LAB.SCENARIO_TASKS", { tasks: s.tasks.join(", ") }) }}</p>
              <div class="sp-actions">
                <VcButton
                  size="sm"
                  :variant="s.id === state?.activeScenarioId ? 'outline' : 'primary'"
                  :loading="busy === s.id"
                  @click="activate(s.id)"
                  >{{ s.id === state?.activeScenarioId ? t("SECURITY_POSTURE.LAB.RESTART") : t("SECURITY_POSTURE.LAB.START") }}</VcButton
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
            <h3>{{ t("SECURITY_POSTURE.LAB.SCENARIO_STEPS") }}</h3>
            <VcInput
              v-model="iteration"
              class="sp-lab__iteration"
              :label="t('SECURITY_POSTURE.LAB.ITERATION_LABEL')"
              placeholder="R1-i1"
            />
          </header>
          <div
            v-if="running"
            class="sp-lab__running"
            data-sp-ignore
          >
            <span
              >{{ runningText[0] }}<b>{{ running.taskId }}</b>{{ runningText[1] }}</span
            >
            <VcButton
              size="sm"
              icon="lucide-flag"
              @click="finish"
              >{{ t("SECURITY_POSTURE.LAB.DONE") }}</VcButton
            >
            <VcButton
              size="sm"
              variant="ghost"
              @click="cancel"
              >{{ t("SECURITY_POSTURE.LAB.CANCEL") }}</VcButton
            >
          </div>
          <article
            v-for="step in activeScenario.steps"
            :key="step.taskId"
            class="sp-lab__step"
          >
            <div class="sp-lab__step-head">
              <b>{{ step.taskId }}</b> {{ step.title }}
              <span class="sp-note">{{ t("SECURITY_POSTURE.LAB.BUDGET", { budget: budget(step.taskId) }) }}</span>
            </div>
            <div class="sp-lab__paths">
              <div>
                <span class="sp-section-title">{{ t("SECURITY_POSTURE.LAB.IN_BACKOFFICE") }}</span>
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
                  >{{ t("SECURITY_POSTURE.LAB.TIME_IT") }}</VcButton
                >
              </div>
              <div v-if="step.mcpPath.length">
                <span class="sp-section-title">{{ t("SECURITY_POSTURE.LAB.WITH_AGENT") }}</span>
                <p class="sp-lab__prompt">“{{ step.prompt }}”</p>
                <p class="sp-note">{{ t("SECURITY_POSTURE.LAB.TOOL_CALLS", { tools: step.mcpPath.join(" → ") }) }}</p>
                <div class="sp-actions">
                  <VcButton
                    size="sm"
                    variant="outline"
                    icon="lucide-copy"
                    data-sp-ignore
                    @click="copy(step.prompt ?? '')"
                    >{{ t("SECURITY_POSTURE.LAB.COPY_PROMPT") }}</VcButton
                  >
                  <VcButton
                    size="sm"
                    variant="ghost"
                    data-sp-ignore
                    @click="recordAgent(step.taskId, step.mcpPath)"
                    >{{ t("SECURITY_POSTURE.LAB.RECORD_AGENT_RUN") }}</VcButton
                  >
                </div>
              </div>
            </div>
          </article>
        </section>

        <section class="sp-panel" data-tour="lab-measured">
          <header class="sp-panel__header">
            <h3>{{ t("SECURITY_POSTURE.LAB.MEASURED") }}</h3>
            <button
              type="button"
              class="sp-link"
              data-sp-ignore
              @click="loadMetrics"
            >
              {{ t("SECURITY_POSTURE.LAB.REFRESH") }}
            </button>
          </header>
          <p
            v-if="!metrics.length"
            class="sp-empty"
          >
            {{ t("SECURITY_POSTURE.LAB.MEASURED_EMPTY") }}
          </p>
          <div
            v-else
            class="sp-scroll"
          >
            <table class="sp-table">
              <thead>
                <tr>
                  <th>{{ t("SECURITY_POSTURE.LAB.COL_TASK") }}</th>
                  <th>{{ t("SECURITY_POSTURE.LAB.COL_ITERATION") }}</th>
                  <th>{{ t("SECURITY_POSTURE.LAB.COL_CHANNEL") }}</th>
                  <th class="num">{{ t("SECURITY_POSTURE.LAB.COL_RUNS") }}</th>
                  <th class="num">{{ t("SECURITY_POSTURE.LAB.COL_CLICKS") }}</th>
                  <th class="num">{{ t("SECURITY_POSTURE.LAB.COL_BUDGET") }}</th>
                  <th class="num">{{ t("SECURITY_POSTURE.LAB.COL_SECONDS") }}</th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="m in metrics"
                  :key="`${m.taskId}-${m.iteration}-${m.device}-${m.channel}`"
                >
                  <td>{{ m.taskId }}</td>
                  <td>{{ m.iteration ?? "—" }}</td>
                  <td>{{ m.channel === "mcp" ? t("SECURITY_POSTURE.LAB.CHANNEL_AGENT") : m.device }}</td>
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
import { t } from "../i18n";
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
const runningText = computed(() =>
  around("SECURITY_POSTURE.LAB.RUNNING", "task", { clicks: running.value?.clicks, seconds: elapsed.value, device: running.value?.device }),
);

function localStorageGet(key: string) {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function budget(taskId: string) {
  const b = BUDGETS[taskId];
  return b ? t("SECURITY_POSTURE.LAB.BUDGET_CLICKS", { desktop: b[0], phone: b[1] }) : "—";
}

/** the translated text split around one placeholder, so the value between can be styled (e.g. bold) */
function around(key: string, name: string, named: Record<string, unknown> = {}): [string, string] {
  const MARK = "\u2063";
  const [before = "", after = ""] = t(key, { ...named, [name]: MARK }).split(MARK);
  return [before, after];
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
    notification.success(t("SECURITY_POSTURE.LAB.SCENARIO_STARTED", { score: a.score, opened: a.openedFindings, regressed: a.regressedFindings }));
    await load();
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    busy.value = undefined;
  }
}

async function stop() {
  await api.deactivateScenario();
  notification.success(t("SECURITY_POSTURE.LAB.SCENARIO_STOPPED"));
  await load();
}

function start(taskId: string) {
  try {
    localStorage.setItem("securityPosture.iteration", iteration.value);
  } catch {
    // not remembered
  }
  running.value = startTask(taskId, iteration.value, state.value?.activeScenarioId);
  notification(t("SECURITY_POSTURE.LAB.TIMING_STARTED", { task: taskId }));
}

async function finish() {
  const task = await endTask();
  running.value = undefined;
  if (task)
    notification.success(t("SECURITY_POSTURE.LAB.TASK_FINISHED", { task: task.taskId, clicks: task.clicks, seconds: Math.round((Date.now() - task.startedAt) / 1000) }));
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
  if (await copyText(prompt)) notification.success(t("SECURITY_POSTURE.LAB.PROMPT_COPIED"));
}

async function recordAgent(taskId: string, tools: string[]) {
  await recordMcpRun(taskId, iteration.value, state.value?.activeScenarioId, 1, tools);
  notification.success(t("SECURITY_POSTURE.LAB.AGENT_RUN_RECORDED", { tools: tools.length }));
  await loadMetrics();
}

const toolbar: IBladeToolbar[] = [
  { id: "refresh", title: computed(() => t("SECURITY_POSTURE.LAB.REFRESH")), icon: "lucide-refresh-cw", clickHandler: load },
  { id: "tour", title: computed(() => t("SECURITY_POSTURE.LAB.DEMO_TOUR")), icon: "lucide-presentation", clickHandler: () => startTour() },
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
