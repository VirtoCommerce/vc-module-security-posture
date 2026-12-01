<template>
  <VcBlade
    title="Security posture"
    :subtitle="subtitle"
    :toolbar-items="toolbar"
    :loading="loading"
    width="55%"
  >
    <VcContainer>
      <div
        v-if="summary"
        class="sp-overview"
      >
        <VcBanner
          v-if="summary.scenarioId"
          variant="warning"
          icon="lucide-flask-conical"
        >
          Emulator scenario <b>{{ summary.scenarioId }}</b> is active: you see emulated facts, not this installation.
          {{ hasAccess("security-posture:manage") ? "Stop it in Security › Lab." : "An administrator can stop it in Security › Lab." }}
        </VcBanner>

        <VcBanner
          v-if="!summary.lastAssessment"
          variant="info"
          icon="lucide-info"
        >
          No assessment yet. Run the first one to see the posture of this installation.
        </VcBanner>

        <section class="sp-hero" data-tour="hero">
          <ScoreRing
            :score="summary.score"
            :target="summary.target"
          />
          <div class="sp-hero__text">
            <div class="sp-hero__headline">
              <span class="sp-hero__delta" :class="deltaClass">{{ deltaText }}</span>
              <span class="sp-hero__target">target {{ summary.target }}</span>
            </div>
            <p class="sp-hero__line">
              {{ summary.controlsPassing }} of {{ summary.controlsEvaluated }} controls pass ·
              {{ summary.environment }} ·
              assessed {{ relative(summary.lastAssessment?.completedDate) }}
              <template v-if="summary.lastAssessment"> ({{ triggerLabel(summary.lastAssessment.trigger) }})</template>
            </p>
            <div class="sp-kpis" data-tour="kpis">
              <button
                v-for="kpi in kpis"
                :key="kpi.id"
                type="button"
                class="sp-kpi"
                :class="[`sp-kpi--${kpi.tone}`, { 'sp-kpi--zero': !kpi.value }]"
                @click="kpi.open()"
              >
                <span class="sp-kpi__value">{{ kpi.value }}</span>
                <span class="sp-kpi__label">{{ kpi.label }}</span>
              </button>
            </div>
          </div>
        </section>

        <div class="sp-columns">
          <section class="sp-panel" data-tour="actions">
            <header class="sp-panel__header">
              <h3>Do next</h3>
              <button
                type="button"
                class="sp-link"
                @click="openFindings({})"
              >
                All findings
              </button>
            </header>
            <FindingList
              v-if="actions.length"
              :items="actions"
              :active-id="activeChildParam"
              @open="openFinding"
            />
            <p
              v-else
              class="sp-empty"
            >
              Nothing to fix. Every evaluated control passes.
            </p>
          </section>

          <section class="sp-panel" data-tour="categories">
            <header class="sp-panel__header">
              <h3>By category</h3>
            </header>
            <ul class="sp-cats">
              <li
                v-for="c in summary.categories"
                :key="c.category"
              >
                <button
                  type="button"
                  class="sp-cat"
                  @click="openFindings({ category: c.category })"
                >
                  <VcIcon
                    :icon="CATEGORY_ICONS[c.category] ?? 'lucide-shield'"
                    size="s"
                  />
                  <span class="sp-cat__name">{{ CATEGORY_LABELS[c.category] ?? c.category }}</span>
                  <span
                    class="sp-cat__bar"
                    aria-hidden="true"
                    ><i
                      :class="`sp-cat__fill--${scoreTone(c.score, summary.target)}`"
                      :style="{ width: `${c.score}%` }"
                    ></i
                  ></span>
                  <span class="sp-cat__score">{{ c.score }}</span>
                  <span
                    class="sp-cat__open"
                    :class="{ 'sp-cat__open--zero': !c.open }"
                    >{{ c.open ? `${c.open} open` : "clear" }}</span
                  >
                </button>
              </li>
            </ul>
          </section>
        </div>

        <section
          v-if="summary.frameworks.length"
          class="sp-panel" data-tour="frameworks"
        >
          <header class="sp-panel__header">
            <h3>Compliance</h3>
            <button
              type="button"
              class="sp-link"
              @click="openWorkspace('SecurityPostureCompliance')"
            >
              Coverage and evidence
            </button>
          </header>
          <div class="sp-frameworks">
            <div
              v-for="f in summary.frameworks"
              :key="f.framework"
              class="sp-framework"
            >
              <span class="sp-framework__title">{{ f.title }}</span>
              <span
                class="sp-cat__bar"
                aria-hidden="true"
                ><i
                  class="sp-cat__fill--good"
                  :style="{ width: `${f.requirements ? (100 * f.passing) / f.requirements : 0}%` }"
                ></i
              ></span>
              <span class="sp-framework__count">{{ f.passing }}/{{ f.requirements }}</span>
            </div>
          </div>
          <p class="sp-note">Requirement mappings are proposals, not verified by an assessor.</p>
        </section>

        <section class="sp-panel sp-ask" data-tour="ask">
          <header class="sp-panel__header">
            <h3>Ask your agent</h3>
            <span class="sp-note">Copies the prompt for Claude or another agent connected to /admin/mcp</span>
          </header>
          <div class="sp-ask__chips">
            <button
              v-for="p in ASK_AGENT_PROMPTS"
              :key="p"
              type="button"
              class="sp-chip"
              @click="copyPrompt(p)"
            >
              <VcIcon
                icon="lucide-sparkles"
                size="xs"
              />
              {{ p }}
            </button>
          </div>
        </section>
      </div>
      <div
        v-else-if="loadError"
        class="sp-overview"
      >
        <VcBanner
          variant="danger"
          icon="lucide-circle-alert"
        >
          Couldn't load the security posture: {{ loadError }}
          <button
            type="button"
            class="sp-link"
            @click="load"
          >
            Try again
          </button>
        </VcBanner>
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
import { notification, useBlade, usePermissions, type IBladeToolbar } from "@vc-shell/framework";
import { VcBanner, VcBlade, VcContainer, VcIcon } from "@vc-shell/framework/ui";
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { api, type PostureSummary } from "../api";
import FindingList from "../components/FindingList.vue";
import ScoreRing from "../components/ScoreRing.vue";
import { startTour } from "../tour/tour";
import { ASK_AGENT_PROMPTS, CATEGORY_ICONS, CATEGORY_LABELS, copyText, daysUntil, formatDate, relative, scoreTone } from "../format";

defineBlade({ url: "/security-posture", name: "SecurityPostureOverview", isWorkspace: true, permissions: ["security-posture:read"] });

const { openBlade, activeChildParam, exposeToChildren } = useBlade();
const { hasAccess } = usePermissions();

const summary = ref<PostureSummary>();
const loading = ref(false);
const running = ref(false);

const loadError = ref<string>();

async function load() {
  loading.value = true;
  loadError.value = undefined;
  try {
    summary.value = await api.summary();
  } catch (error) {
    loadError.value = (error as Error).message;
  } finally {
    loading.value = false;
  }
}

async function runAssessment() {
  running.value = true;
  try {
    const result = await api.runAssessment();
    notification.success(`Assessed: score ${result.score}, ${result.openedFindings} opened, ${result.resolvedFindings} resolved.`);
    await load();
  } catch (error) {
    notification.error(`The assessment failed: ${(error as Error).message}`);
  } finally {
    running.value = false;
  }
}

const subtitle = computed(() =>
  summary.value?.lastAssessment ? `Last assessed ${formatDate(summary.value.lastAssessment.completedDate)}` : "Not assessed yet",
);

const deltaText = computed(() => {
  const d = summary.value?.scoreDelta ?? 0;
  if (d > 0) return `▲ ${d} points this week`;
  if (d < 0) return `▼ ${Math.abs(d)} points this week`;
  return "No change this week";
});
const deltaClass = computed(() => ((summary.value?.scoreDelta ?? 0) > 0 ? "up" : (summary.value?.scoreDelta ?? 0) < 0 ? "down" : ""));

function triggerLabel(trigger: string) {
  return (
    { manual: "run by hand", schedule: "daily schedule", startup: "after start-up", change: "after a change", agent: "by an agent", emulator: "emulator", "rule-pack": "after a rule update" }[trigger] ?? trigger
  );
}

const waiting = computed(() => (summary.value ? summary.value.pendingChanges + summary.value.pendingRiskAcceptances : 0));

const kpis = computed(() => {
  const s = summary.value;
  if (!s) return [];
  return [
    { id: "critical", label: "Critical open", value: s.openBySeverity.Critical ?? 0, tone: "danger", open: () => openFindings({ severity: "Critical" }) },
    { id: "high", label: "High open", value: s.openBySeverity.High ?? 0, tone: "warn", open: () => openFindings({ severity: "High" }) },
    { id: "regressed", label: "Regressed", value: s.regressed, tone: "danger", open: () => openFindings({ state: "Regressed" }) },
    { id: "late", label: "Past due", value: s.pastDue, tone: "warn", open: () => openFindings({ pastDue: true }) },
    { id: "waiting", label: "Waiting for approval", value: waiting.value, tone: "info", open: () => openWorkspace("SecurityPostureApprovals") },
  ];
});

const actions = computed(() =>
  (summary.value?.topActions ?? []).map((a) => {
    const days = daysUntil(a.dueDate);
    return {
      id: a.findingId,
      title: a.title,
      severity: a.severity,
      asset: a.assetName,
      owner: a.ownerName,
      due: days === undefined ? undefined : days < 0 ? `${-days} d` : `in ${days} d`,
      pastDue: a.pastDue,
      regressed: a.regressed,
      points: a.points,
    };
  }),
);

function openFinding(id: string) {
  openBlade({ name: "SecurityPostureFinding", param: id });
}

function openFindings(filter: Record<string, unknown>) {
  openBlade({ name: "SecurityPostureFindings", isWorkspace: true, options: filter });
}

function openWorkspace(name: string) {
  openBlade({ name, isWorkspace: true });
}

async function copyPrompt(prompt: string) {
  const ok = await copyText(prompt);
  if (ok) notification.success("Prompt copied. Paste it in your agent.");
  else notification.warning(`Copy this prompt: ${prompt}`);
}

const toolbar = computed<IBladeToolbar[]>(() => [
  {
    id: "run",
    title: running.value ? "Assessing…" : "Assess now",
    icon: "lucide-play",
    disabled: running.value || !hasAccess("security-posture:assess"),
    clickHandler: runAssessment,
  },
  { id: "history", title: "History", icon: "lucide-history", clickHandler: () => openBlade({ name: "SecurityPostureAssessments" }) },
  { id: "refresh", title: "Refresh", icon: "lucide-refresh-cw", clickHandler: load },
  { id: "tour", title: "Demo tour", icon: "lucide-presentation", clickHandler: () => startTour() },
]);

exposeToChildren({ reload: load });

// No polling: background requests would keep an idle Backoffice session alive (PCI DSS 8.2.8). Coming back to the
// window is a person's action, so the posture refreshes then, at most every 30 seconds.
let lastLoad = 0;
function refreshOnReturn() {
  if (document.visibilityState !== "visible" || loading.value || Date.now() - lastLoad < 30_000) return;
  load();
}
watch(loading, (now) => {
  if (!now) lastLoad = Date.now();
});
onMounted(() => {
  load();
  window.addEventListener("focus", refreshOnReturn);
  document.addEventListener("visibilitychange", refreshOnReturn);
});
onBeforeUnmount(() => {
  window.removeEventListener("focus", refreshOnReturn);
  document.removeEventListener("visibilitychange", refreshOnReturn);
});
</script>

<style lang="scss">
@use "../styles/shared";
</style>
