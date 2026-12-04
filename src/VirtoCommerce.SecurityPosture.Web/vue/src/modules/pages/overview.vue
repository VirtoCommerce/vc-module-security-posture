<template>
  <VcBlade
    :title="t('SECURITY_POSTURE.OVERVIEW.TITLE')"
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
          v-if="tourHint"
          variant="info"
        >
          <span class="sp-tour-hint">
            <span class="sp-tour-hint__text">
              <VcIcon
                icon="lucide-presentation"
                size="m"
              />
              {{ t("SECURITY_POSTURE.OVERVIEW.TOUR_HINT") }}
            </span>
            <span class="sp-tour-hint__actions">
              <VcButton
                size="sm"
                @click="closeTourHint(true)"
                >{{ t("SECURITY_POSTURE.OVERVIEW.TOUR_HINT_START") }}</VcButton
              >
              <VcButton
                size="sm"
                variant="outline"
                @click="closeTourHint(false)"
                >{{ t("SECURITY_POSTURE.OVERVIEW.TOUR_HINT_DISMISS") }}</VcButton
              >
            </span>
          </span>
        </VcBanner>

        <VcBanner
          v-if="summary.scenarioId"
          variant="warning"
          icon="lucide-flask-conical"
        >
          {{ t("SECURITY_POSTURE.OVERVIEW.EMULATOR_SCENARIO") }} <b>{{ summary.scenarioId }}</b> {{ t("SECURITY_POSTURE.OVERVIEW.EMULATOR_ACTIVE") }}
          {{ hasAccess("security-posture:manage") ? t("SECURITY_POSTURE.OVERVIEW.EMULATOR_STOP") : t("SECURITY_POSTURE.OVERVIEW.EMULATOR_STOP_ADMIN") }}
        </VcBanner>

        <!-- Security Guard in lockdown: the first thing anyone opening Security sees -->
        <button
          v-if="guardLevel === 3"
          type="button"
          class="sp-guard-alarm"
          role="alert"
          @click="openWorkspace('SecurityPostureGuard')"
        >
          <VcIcon
            icon="lucide-siren"
            size="m"
          />
          <span>
            <b>{{ t("SECURITY_POSTURE.OVERVIEW.GUARD_LOCKDOWN") }}</b>
            {{
              guard?.lockdownUntil
                ? t("SECURITY_POSTURE.OVERVIEW.GUARD_LOCKDOWN_UNTIL", { date: formatDateTime(guard.lockdownUntil) })
                : t("SECURITY_POSTURE.OVERVIEW.GUARD_LOCKDOWN_OPEN")
            }}
          </span>
        </button>

        <VcBanner
          v-if="!summary.lastAssessment"
          variant="info"
          icon="lucide-info"
        >
          {{ t("SECURITY_POSTURE.OVERVIEW.NO_ASSESSMENT") }}
        </VcBanner>

        <section class="sp-hero" data-tour="hero">
          <ScoreRing
            :score="summary.score"
            :target="summary.target"
          />
          <div class="sp-hero__text">
            <div class="sp-hero__headline">
              <span class="sp-hero__delta" :class="deltaClass">{{ deltaText }}</span>
              <span class="sp-hero__target">{{ t("SECURITY_POSTURE.OVERVIEW.TARGET", { target: summary.target }) }}</span>
            </div>
            <p class="sp-hero__line">
              {{ t("SECURITY_POSTURE.OVERVIEW.CONTROLS_PASS", { passing: summary.controlsPassing, evaluated: summary.controlsEvaluated }) }} ·
              {{ summary.environment }} ·
              {{ t("SECURITY_POSTURE.OVERVIEW.ASSESSED", { when: relative(summary.lastAssessment?.completedDate) }) }}
              <template v-if="summary.lastAssessment"> ({{ triggerLabel(summary.lastAssessment.trigger) }})</template>
            </p>
            <button
              v-if="guard"
              type="button"
              class="sp-guard-chip"
              :class="`sp-guard-chip--${guardLevel}`"
              data-tour="guard-chip"
              @click="openWorkspace('SecurityPostureGuard')"
            >
              <VcIcon
                :icon="LEVEL_ICONS[guardLevel]"
                size="xs"
              />
              {{ guardLine }}
            </button>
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
              <h3>{{ t("SECURITY_POSTURE.OVERVIEW.DO_NEXT") }}</h3>
              <button
                type="button"
                class="sp-link"
                @click="openFindings({})"
              >
                {{ t("SECURITY_POSTURE.OVERVIEW.ALL_FINDINGS") }}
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
              {{ t("SECURITY_POSTURE.OVERVIEW.NOTHING_TO_FIX") }}
            </p>
          </section>

          <section class="sp-panel" data-tour="categories">
            <header class="sp-panel__header">
              <h3>{{ t("SECURITY_POSTURE.OVERVIEW.BY_CATEGORY") }}</h3>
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
                    >{{ c.open ? t("SECURITY_POSTURE.OVERVIEW.CATEGORY_OPEN", { count: c.open }) : t("SECURITY_POSTURE.OVERVIEW.CATEGORY_CLEAR") }}</span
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
            <h3>{{ t("SECURITY_POSTURE.OVERVIEW.COMPLIANCE") }}</h3>
            <button
              type="button"
              class="sp-link"
              @click="openWorkspace('SecurityPostureCompliance')"
            >
              {{ t("SECURITY_POSTURE.OVERVIEW.COVERAGE_AND_EVIDENCE") }}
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
          <p class="sp-note">{{ t("SECURITY_POSTURE.OVERVIEW.MAPPINGS_NOTE") }}</p>
        </section>

        <section class="sp-panel sp-ask" data-tour="ask">
          <header class="sp-panel__header">
            <h3>{{ t("SECURITY_POSTURE.OVERVIEW.ASK_AGENT") }}</h3>
            <span class="sp-note">{{ t("SECURITY_POSTURE.OVERVIEW.ASK_AGENT_NOTE") }}</span>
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
          {{ t("SECURITY_POSTURE.OVERVIEW.LOAD_ERROR", { error: loadError }) }}
          <button
            type="button"
            class="sp-link"
            @click="load"
          >
            {{ t("SECURITY_POSTURE.OVERVIEW.TRY_AGAIN") }}
          </button>
        </VcBanner>
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
import { notification, useBlade, usePermissions, type IBladeToolbar } from "@vc-shell/framework";
import { VcBanner, VcBlade, VcButton, VcContainer, VcIcon } from "@vc-shell/framework/ui";
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { api, guardLevelIndex, type GuardStatus, type PostureSummary } from "../api";
import FindingList from "../components/FindingList.vue";
import ScoreRing from "../components/ScoreRing.vue";
import { startTour } from "../tour/tour";
import { t } from "../i18n";
import { ASK_AGENT_PROMPTS, CATEGORY_ICONS, CATEGORY_LABELS, copyText, daysUntil, formatDate, formatDateTime, relative, scoreTone } from "../format";
import { LEVEL_ICONS, levelName } from "../guard-format";

defineBlade({ url: "/security-posture", name: "SecurityPostureOverview", isWorkspace: true, permissions: ["security-posture:read"] });

const { openBlade, activeChildParam, exposeToChildren } = useBlade();
const { hasAccess } = usePermissions();

const summary = ref<PostureSummary>();
const loading = ref(false);
const running = ref(false);

const loadError = ref<string>();

// Security Guard's level and last week, next to the score; a server without the Guard API just doesn't show it
const guard = ref<GuardStatus>();
const guardLevel = computed(() => guardLevelIndex(guard.value?.level));
const guardLine = computed(() => {
  const stopped = (guard.value?.lastWeek.Block ?? 0) + (guard.value?.lastWeek.RequireApproval ?? 0);
  return t("SECURITY_POSTURE.OVERVIEW.GUARD_LINE", { level: guardLevel.value, name: levelName(guardLevel.value), count: stopped });
});

async function loadGuard() {
  guard.value = await api.guardStatus().catch(() => undefined);
}

async function load() {
  loading.value = true;
  loadError.value = undefined;
  void loadGuard();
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
    notification.success(t("SECURITY_POSTURE.OVERVIEW.ASSESSED_NOTIFICATION", { score: result.score, opened: result.openedFindings, resolved: result.resolvedFindings }));
    await load();
  } catch (error) {
    notification.error(t("SECURITY_POSTURE.OVERVIEW.ASSESSMENT_FAILED", { error: (error as Error).message }));
  } finally {
    running.value = false;
  }
}

const subtitle = computed(() =>
  summary.value?.lastAssessment ? t("SECURITY_POSTURE.OVERVIEW.LAST_ASSESSED", { date: formatDate(summary.value.lastAssessment.completedDate) }) : t("SECURITY_POSTURE.OVERVIEW.NOT_ASSESSED"),
);

const deltaText = computed(() => {
  const d = summary.value?.scoreDelta ?? 0;
  if (d > 0) return t("SECURITY_POSTURE.OVERVIEW.DELTA_UP", { points: d });
  if (d < 0) return t("SECURITY_POSTURE.OVERVIEW.DELTA_DOWN", { points: Math.abs(d) });
  return t("SECURITY_POSTURE.OVERVIEW.DELTA_NONE");
});
const deltaClass = computed(() => {
  const d = summary.value?.scoreDelta ?? 0;
  if (d > 0) return "up";
  if (d < 0) return "down";
  return "";
});

function dueLabel(days?: number): string | undefined {
  if (days === undefined) return undefined;
  if (days < 0) return t("SECURITY_POSTURE.OVERVIEW.DUE_DAYS", { days: -days });
  if (days === 0) return t("SECURITY_POSTURE.OVERVIEW.DUE_TODAY");
  return t("SECURITY_POSTURE.OVERVIEW.DUE_IN_DAYS", { days });
}

function triggerLabel(trigger: string) {
  return (
    {
      manual: t("SECURITY_POSTURE.OVERVIEW.TRIGGER_MANUAL"),
      schedule: t("SECURITY_POSTURE.OVERVIEW.TRIGGER_SCHEDULE"),
      startup: t("SECURITY_POSTURE.OVERVIEW.TRIGGER_STARTUP"),
      change: t("SECURITY_POSTURE.OVERVIEW.TRIGGER_CHANGE"),
      agent: t("SECURITY_POSTURE.OVERVIEW.TRIGGER_AGENT"),
      emulator: t("SECURITY_POSTURE.OVERVIEW.TRIGGER_EMULATOR"),
      "rule-pack": t("SECURITY_POSTURE.OVERVIEW.TRIGGER_RULE_PACK"),
    }[trigger] ?? trigger
  );
}

// fixes, risk acceptances and Security Guard requests all wait in Approvals
const waiting = computed(() =>
  summary.value ? summary.value.pendingChanges + summary.value.pendingRiskAcceptances + (guard.value?.pendingRequests ?? 0) : 0,
);

const kpis = computed(() => {
  const s = summary.value;
  if (!s) return [];
  return [
    { id: "critical", label: t("SECURITY_POSTURE.OVERVIEW.KPI_CRITICAL"), value: s.openBySeverity.Critical ?? 0, tone: "danger", open: () => openFindings({ severity: "Critical" }) },
    { id: "high", label: t("SECURITY_POSTURE.OVERVIEW.KPI_HIGH"), value: s.openBySeverity.High ?? 0, tone: "warn", open: () => openFindings({ severity: "High" }) },
    { id: "regressed", label: t("SECURITY_POSTURE.OVERVIEW.KPI_REGRESSED"), value: s.regressed, tone: "danger", open: () => openFindings({ state: "Regressed" }) },
    { id: "late", label: t("SECURITY_POSTURE.OVERVIEW.KPI_PAST_DUE"), value: s.pastDue, tone: "warn", open: () => openFindings({ pastDue: true }) },
    { id: "waiting", label: t("SECURITY_POSTURE.OVERVIEW.KPI_WAITING"), value: waiting.value, tone: "info", open: () => openWorkspace("SecurityPostureApprovals") },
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
      due: dueLabel(days),
      pastDue: a.pastDue,
      regressed: a.regressed,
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
  if (ok) notification.success(t("SECURITY_POSTURE.OVERVIEW.PROMPT_COPIED"));
  else notification.warning(t("SECURITY_POSTURE.OVERVIEW.COPY_PROMPT", { prompt }));
}

const toolbar = computed<IBladeToolbar[]>(() => [
  {
    id: "run",
    title: running.value ? t("SECURITY_POSTURE.OVERVIEW.ASSESSING") : t("SECURITY_POSTURE.OVERVIEW.ASSESS_NOW"),
    icon: "lucide-play",
    disabled: running.value || !hasAccess("security-posture:assess"),
    clickHandler: runAssessment,
  },
  { id: "history", title: t("SECURITY_POSTURE.OVERVIEW.HISTORY"), icon: "lucide-history", clickHandler: () => openBlade({ name: "SecurityPostureAssessments" }) },
  // No Refresh: the screen reloads after a scan and when you come back to the window. The demo tour lives in Lab,
  // and a first-visit hint below offers it once.
]);

// First visit: offer the tour once; either answer hides it for good in this browser.
const TOUR_HINT_KEY = "sp-tour-hint-seen";
function readHintSeen() {
  try {
    return localStorage.getItem(TOUR_HINT_KEY) === "1";
  } catch {
    return true;
  }
}
const tourHint = ref(!readHintSeen());
function closeTourHint(start: boolean) {
  tourHint.value = false;
  try {
    localStorage.setItem(TOUR_HINT_KEY, "1");
  } catch {
    // private window: the hint shows again next time, which is harmless
  }
  if (start) startTour();
}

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

.sp-tour-hint {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px 16px;
  width: 100%;

  &__text {
    display: inline-flex;
    align-items: center;
    gap: 10px;

    .vc-icon {
      flex: none;
      color: var(--primary-500, #3d7bd9);
    }
  }

  &__actions {
    display: flex;
    gap: 8px;
  }
}

// two classes: the Admin Shell's `[dir] button` reset outranks a single class
.sp-overview .sp-guard-alarm {
  display: flex;
  align-items: center;
  gap: 12px;
  width: 100%;
  padding: 12px 16px;
  border: 1px solid var(--color-danger-500, #ff4a4a);
  border-radius: 12px;
  background: var(--color-danger-50, #fff1f1);
  color: var(--color-danger-700, #b71414);
  font: inherit;
  font-size: 13px;
  text-align: start;
  cursor: pointer;

  b {
    margin-inline-end: 6px;
    font-size: 14px;
  }

  &:focus-visible {
    outline: 2px solid var(--color-danger-500, #ff4a4a);
    outline-offset: 2px;
  }
}

.sp-hero .sp-guard-chip {
  align-self: flex-start;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 3px 10px;
  border: 1px solid var(--border-default, #ebebeb);
  border-radius: 999px;
  background: var(--bg-subtle, #fafafa);
  color: var(--fg-1, #404040);
  font: inherit;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
  min-height: 28px;

  &:hover {
    border-color: var(--color-primary-400, #5db4dc);
  }

  &:focus-visible {
    outline: 2px solid var(--color-primary-500, #319ed4);
    outline-offset: 2px;
  }

  &--2 {
    border-color: var(--color-warning-500, #f0ad4e);
  }

  &--3 {
    border-color: var(--color-danger-500, #ff4a4a);
    background: var(--color-danger-50, #fff1f1);
    color: var(--color-danger-700, #b71414);
  }

  @container (max-width: 600px) {
    align-self: center;
  }
}
</style>
