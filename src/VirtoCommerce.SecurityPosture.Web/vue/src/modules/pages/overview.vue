<template>
  <VcBlade
    :title="t('SECURITY_POSTURE.HOME.TITLE')"
    :subtitle="subtitle"
    :toolbar-items="toolbar"
    :loading="loading"
    width="55%"
  >
    <VcContainer>
      <div
        v-if="data"
        class="sp-page sp-hn"
      >
        <VcBanner
          v-if="data.summary.scenarioId"
          variant="warning"
          icon="lucide-flask-conical"
        >
          {{ t("SECURITY_POSTURE.OVERVIEW.EMULATOR_SCENARIO") }} <b>{{ data.summary.scenarioId }}</b> {{ t("SECURITY_POSTURE.OVERVIEW.EMULATOR_ACTIVE") }}
        </VcBanner>

        <!-- 1. What needs you: today's items first, then the setup still to do -->
        <section
          class="sp-panel"
          data-tour="needs"
        >
          <header class="sp-panel__header">
            <h3>{{ t("SECURITY_POSTURE.HOME.NEEDS_TITLE") }}</h3>
            <span class="sp-note">{{ meLine }}</span>
          </header>
          <ul class="sp-hn-needs">
            <li
              v-for="(n, i) in needs"
              :key="n.id"
              class="sp-hn-row sp-hn-row--card"
              :class="`is-${n.tone}`"
            >
              <VcIcon
                class="sp-hn-row__icon"
                :icon="n.icon"
                size="m"
              />
              <span class="sp-hn-row__text">
                <b>{{ n.title }}</b>
                <span v-if="n.text">{{ n.text }}</span>
              </span>
              <VcButton
                v-if="n.action"
                class="sp-hn-row__action"
                :variant="i === 0 && n.tone !== 'ok' ? 'primary' : 'outline'"
                @click="n.action.run"
                >{{ n.action.label }}</VcButton
              >
            </li>
          </ul>
          <!-- setup in three stages that tick themselves off from the installation's state -->
          <div
            v-if="!setupDone || showSetup"
            class="sp-hn-setup"
            data-tour="setup"
          >
          <!-- open on the first visit, then as the user left it -->
          <button
            type="button"
            class="sp-hn-setup__header"
            :aria-expanded="setupExpanded"
            @click="toggleSetup"
          >
            <h4>{{ t("SECURITY_POSTURE.HOME.SETUP_TITLE") }}</h4>
            <span class="sp-note">
              {{ setupDone ? t("SECURITY_POSTURE.HOME.SETUP_DONE") : t("SECURITY_POSTURE.HOME.SETUP_PROGRESS", { stage: currentStage + 1, total: stages.length }) }}
              · {{ t("SECURITY_POSTURE.HOME.SETUP_TASKS", { done: tasksDone, total: tasksTotal }) }}
            </span>
            <VcIcon
              class="sp-hn-setup__chevron"
              :icon="setupExpanded ? 'lucide-chevron-up' : 'lucide-chevron-down'"
              size="s"
            />
          </button>
          <template v-if="setupExpanded">
          <div
            class="sp-hn-progress"
            role="progressbar"
            :aria-valuenow="tasksDone"
            :aria-valuemax="tasksTotal"
            :aria-label="t('SECURITY_POSTURE.HOME.SETUP_TASKS', { done: tasksDone, total: tasksTotal })"
          >
            <span :style="{ width: `${tasksTotal ? (tasksDone / tasksTotal) * 100 : 0}%` }" />
          </div>
          <ol
            class="sp-hn-stages"
            :aria-label="t('SECURITY_POSTURE.HOME.SETUP_TITLE')"
          >
            <li
              v-for="(s, i) in stages"
              :key="s.id"
            >
              <button
                type="button"
                class="sp-hn-stage"
                :class="{ 'is-done': s.done, 'is-now': i === shownStage, 'is-current': i === currentStage && !setupDone }"
                :aria-current="i === currentStage ? 'step' : undefined"
                @click="pickedStage = i"
              >
                <span class="sp-hn-stage__num">
                  <VcIcon
                    v-if="s.done"
                    icon="lucide-check"
                    size="s"
                  />
                  <template v-else>{{ i + 1 }}</template>
                </span>
                <span class="sp-hn-stage__text">
                  <b>{{ s.title }}</b>
                  <span>{{ s.short }}</span>
                </span>
              </button>
            </li>
          </ol>
          <div class="sp-hn-stage-body">
            <p class="sp-hn-stage-body__what">{{ stages[shownStage].what }}</p>
            <!-- Protect refuses to start while nobody else could approve: say so before the person gets there -->
            <p
              v-if="stages[shownStage].id === 'guard' && secondPersonMissing"
              class="sp-hn-stage-body__warn"
            >
              <VcIcon
                icon="lucide-triangle-alert"
                size="s"
              />
              <span>{{ t("SECURITY_POSTURE.HOME.STAGE_GUARD_NEEDS_SECOND") }}</span>
              <button
                type="button"
                class="sp-link"
                @click="pickedStage = stages.findIndex((x) => x.id === 'second')"
              >
                {{ t("SECURITY_POSTURE.HOME.STAGE_GUARD_OPEN_SECOND") }}
              </button>
            </p>
            <ul class="sp-hn-tasks">
              <li
                v-for="task in stages[shownStage].tasks"
                :key="task.id"
                class="sp-hn-row"
                :class="{ 'is-done': task.done, 'is-optional': task.optional }"
              >
                <VcIcon
                  class="sp-hn-row__icon sp-hn-tasks__mark"
                  :icon="task.done ? 'lucide-circle-check' : 'lucide-circle'"
                  size="m"
                />
                <span class="sp-hn-row__text">
                  <b>{{ task.title }}</b>
                  <span v-if="task.detail">{{ task.detail }}</span>
                </span>
                <VcButton
                  v-if="task.action && (!task.done || task.repeatable)"
                  class="sp-hn-row__action"
                  variant="outline"
                  @click="task.action.run"
                  >{{ task.action.label }}</VcButton
                >
              </li>
            </ul>
            <!-- the roles, explained where they are needed instead of in getting-started.md -->
            <button
              v-if="stages[shownStage].id === 'second'"
              type="button"
              class="sp-link sp-hn-self-start"
              :aria-expanded="showRoleHelp"
              @click="showRoleHelp = !showRoleHelp"
            >
              {{ showRoleHelp ? t("SECURITY_POSTURE.HOME.ROLES_HIDE") : t("SECURITY_POSTURE.HOME.ROLES_SHOW") }}
            </button>
            <div
              v-if="stages[shownStage].id === 'second' && showRoleHelp"
              class="sp-hn-help"
            >
              <p>{{ t("SECURITY_POSTURE.HOME.ROLES_HELP") }}</p>
              <dl>
                <dt>{{ t("SECURITY_POSTURE.HOME.ROLE_OFFICER") }}</dt>
                <dd><code>access, read, assess, remediate, accept-risk, evidence, manage</code></dd>
                <dt>{{ t("SECURITY_POSTURE.HOME.ROLE_APPROVER") }}</dt>
                <dd><code>access, read, approve</code></dd>
              </dl>
              <p class="sp-note">{{ t("SECURITY_POSTURE.HOME.ROLES_HELP_NOTE") }}</p>
            </div>
          </div>
          </template>
          <button
            v-if="setupDone"
            type="button"
            class="sp-link sp-hn-self-start"
            @click="showSetup = false"
          >
            {{ t("SECURITY_POSTURE.HOME.SETUP_HIDE") }}
          </button>
          </div>
        <button
          v-else
          type="button"
          class="sp-hn-setup-done"
          @click="showSetup = true"
        >
          <VcIcon
            icon="lucide-circle-check"
            size="s"
          />
          {{ t("SECURITY_POSTURE.HOME.SETUP_DONE") }}
        </button>
        </section>

        <!-- 2. State: the score and the counts, compact -->
        <section
          class="sp-panel sp-hn-state"
          data-tour="categories"
        >
          <div class="sp-hn-state__ring">
            <ScoreRing
              :score="data.summary.score"
              :target="data.summary.target"
              :size="88"
            />
          </div>
          <div class="sp-hn-state__main">
            <div class="sp-hn-state__head">
              <h3 class="sp-hn-state__title">{{ t("SECURITY_POSTURE.HOME.STATE_TITLE") }}</h3>
              <p class="sp-hn-state__meta">
                <span>{{ t("SECURITY_POSTURE.HOME.STATE_TARGET", { target: data.summary.target }) }}</span>
                <span aria-hidden="true">·</span>
                <span :class="deltaClass">{{ deltaText }}</span>
              </p>
            </div>
            <!-- each count opens what it counts -->
            <div class="sp-hn-chips">
              <button
                v-for="c in stateChips"
                :key="c.id"
                type="button"
                class="sp-hn-chip"
                :class="[`is-${c.tone}`, { 'is-zero': c.zero }]"
                @click="c.open"
              >
                <span class="sp-hn-chip__value">{{ c.value }}</span>
                <span>{{ c.label }}</span>
              </button>
              <!-- the guard's mode is a state, not a count: its own chip with a status dot -->
              <button
                type="button"
                class="sp-hn-chip sp-hn-chip--status"
                :class="mode === 'Protect' ? 'is-ok' : 'is-warn'"
                @click="openWorkspace('SecurityPostureGuard')"
              >
                <span
                  class="sp-hn-chip__dot"
                  aria-hidden="true"
                />
                <span>{{ t("SECURITY_POSTURE.HOME.CHIP_GUARD") }}:</span>
                <span class="sp-hn-chip__value">{{ modeName(mode) }}</span>
              </button>
            </div>
          </div>
          <!-- categories with something open, most open first; the rest pass -->
          <ul
            v-if="openCategories.length"
            class="sp-hn-cats"
            :aria-label="t('SECURITY_POSTURE.HOME.CATEGORIES')"
          >
            <li
              v-for="c in openCategories"
              :key="c.category"
            >
              <button
                type="button"
                class="sp-hn-cat"
                @click="openFindings({ category: c.category })"
              >
                <VcIcon
                  :icon="CATEGORY_ICONS[c.category] ?? 'lucide-shield'"
                  size="s"
                />
                <span class="sp-hn-cat__name">{{ CATEGORY_LABELS[c.category] ?? c.category }}</span>
                <span class="sp-hn-cat__bar"><span :style="{ width: `${c.score}%` }" /></span>
                <span
                  class="sp-hn-cat__open"
                  :class="{ 'is-critical': c.critical }"
                  >{{ t("SECURITY_POSTURE.HOME.CAT_OPEN", { count: c.open }) }}</span
                >
              </button>
            </li>
          </ul>
          <p
            v-if="passingCategories"
            class="sp-note sp-hn-cats-note"
          >
            {{ t("SECURITY_POSTURE.HOME.CATS_PASSING", { count: passingCategories }) }}
          </p>
        </section>

        <!-- 3. Start here: risks that are worse together first, then the fixes that add the most -->
        <section
          v-if="startHere.length"
          class="sp-panel"
          data-tour="actions"
        >
          <header class="sp-panel__header">
            <h3>{{ t("SECURITY_POSTURE.HOME.START_TITLE") }}</h3>
            <button
              type="button"
              class="sp-link"
              @click="openFindings({})"
            >
              {{ t("SECURITY_POSTURE.HOME.ALL_FINDINGS", { count: data.summary.openTotal }) }}
            </button>
          </header>
          <ol class="sp-hn-start">
            <li
              v-for="item in startHere"
              :key="item.id"
            >
              <button
                type="button"
                class="sp-hn-start__item"
                :class="{ 'is-active': item.findingId === activeChildParam }"
                :aria-current="item.findingId === activeChildParam ? 'true' : undefined"
                @click="openFinding(item.findingId)"
              >
                <span class="sp-hn-start__head">
                  <VcStatus
                    v-if="item.severity"
                    :variant="severityVariant(item.severity)"
                    >{{ item.severity }}</VcStatus
                  >
                  <span
                    v-if="item.combo"
                    class="sp-tag sp-tag--danger"
                    >{{ t("SECURITY_POSTURE.HOME.COMBO_TAG") }}</span
                  >
                  <span
                    v-if="item.points"
                    class="sp-hn-points"
                    >+{{ item.points }}</span
                  >
                </span>
                <b class="sp-hn-start__title">{{ item.title }}</b>
                <span class="sp-hn-start__meta">
                  <span v-if="item.impact">{{ item.impact }}</span>
                  <span v-if="item.checked">{{ t("SECURITY_POSTURE.HOME.CHECKED", { when: item.checked }) }}</span>
                </span>
              </button>
            </li>
          </ol>
        </section>

        <!-- 4. Who can approve: the roles, and approvers for a while (PIM-style), checked by the module itself -->
        <section class="sp-panel">
          <header class="sp-panel__header">
            <h3>{{ t("SECURITY_POSTURE.HOME.APPROVERS_TITLE") }}</h3>
          </header>
          <p class="sp-hn-approvers-line">
            {{ approversLine }}
          </p>
          <ul
            v-if="previewFeatures && grants.length"
            class="sp-hn-grants"
          >
            <li
              v-for="g in grants"
              :key="g.id"
              class="sp-hn-row sp-hn-row--card is-info"
            >
              <VcIcon
                class="sp-hn-row__icon"
                icon="lucide-user-round-check"
                size="m"
              />
              <span class="sp-hn-row__text">
                <b>{{ t("SECURITY_POSTURE.HOME.GRANT_LINE", { user: g.userName, date: formatDate(g.validUntil) }) }}</b>
                <span class="sp-note">{{ g.reason }} · {{ t("SECURITY_POSTURE.HOME.GRANT_SCOPE_SHORT") }}</span>
              </span>
              <VcButton
                class="sp-hn-row__action"
                variant="outline"
                @click="revokeGrant(g.id)"
                >{{ t("SECURITY_POSTURE.HOME.GRANT_REVOKE") }}</VcButton
              >
            </li>
          </ul>
          <template v-if="previewFeatures && canManage">
            <VcButton
              v-if="!grantOpen"
              class="sp-hn-self-start"
              variant="outline"
              icon="lucide-user-plus"
              @click="grantOpen = true"
              >{{ t("SECURITY_POSTURE.HOME.GRANT_OPEN") }}</VcButton
            >
            <form
              v-else
              class="sp-hn-grant-form"
              @submit.prevent="addGrant"
            >
              <VcInput
                v-model="grantUser"
                :label="t('SECURITY_POSTURE.HOME.GRANT_WHO')"
                :placeholder="t('SECURITY_POSTURE.HOME.GRANT_WHO_PLACEHOLDER')"
                required
              />
              <VcInput
                v-model="grantDays"
                type="number"
                :label="t('SECURITY_POSTURE.HOME.GRANT_DAYS')"
                :hint="t('SECURITY_POSTURE.HOME.GRANT_DAYS_HINT')"
                required
              />
              <VcInput
                v-model="grantReason"
                class="sp-hn-grant-form__wide"
                :label="t('SECURITY_POSTURE.HOME.GRANT_WHY')"
                :placeholder="t('SECURITY_POSTURE.HOME.GRANT_WHY_PLACEHOLDER')"
                required
              />
              <p class="sp-note sp-hn-grant-form__wide">{{ t("SECURITY_POSTURE.HOME.GRANT_SCOPE") }}</p>
              <p
                v-if="grantError"
                class="sp-hn-error sp-hn-grant-form__wide"
                role="alert"
              >
                {{ grantError }}
              </p>
              <div class="sp-actions sp-hn-grant-form__wide">
                <!-- VcButton doesn't submit the form; Enter in a field still does (@submit above) -->
                <VcButton
                  :loading="grantSaving"
                  :disabled="grantSaving"
                  @click="addGrant"
                  >{{ t("SECURITY_POSTURE.HOME.GRANT_SAVE") }}</VcButton
                >
                <VcButton
                  variant="ghost"
                  @click="grantOpen = false"
                  >{{ t("SECURITY_POSTURE.HOME.CANCEL") }}</VcButton
                >
              </div>
            </form>
          </template>
        </section>
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
// Security posture home (/security-posture): setup in three stages that tick themselves off, what needs
// this person now, where to start, what came back, who can approve, and the score last.
import { notification, useBlade, usePermissions, type IBladeToolbar } from "@vc-shell/framework";
import { VcBanner, VcBlade, VcButton, VcContainer, VcIcon, VcInput, VcStatus } from "@vc-shell/framework/ui";
import { computed, getCurrentInstance, onMounted, ref } from "vue";
import { api, type ApproverGrant, type Severity } from "../api";
import ScoreRing from "../components/ScoreRing.vue";
import { CATEGORY_ICONS, CATEGORY_LABELS, formatDate, formatDateTime, relative, severityVariant } from "../format";
import { modeName } from "../guard-format";
import { guardMode, loadHome, type HomeData } from "../home/data";
import { printFindingsReport } from "../findings-report";
import { componentName, fixPlanOf, VULN_CONTROL } from "../fix-plan";
import { previewFeatures, setPreviewFeatures } from "../preview";
import { t } from "../i18n";
import { useRefreshOnReturn } from "../refresh-on-return";
import { startTour } from "../tour/tour";

defineBlade({ url: "/security-posture", name: "SecurityPostureOverview", isWorkspace: true, permissions: ["security-posture:read"] });

const TOUR_KEY = "sp-tour-hint-seen";
const MAX_GRANT_DAYS = 30;

const { openBlade, activeChildParam } = useBlade();
const { hasAccess } = usePermissions();
const canManage = computed(() => hasAccess("security-posture:manage"));

const data = ref<HomeData>();
const loading = ref(false);
const running = ref(false);

async function load() {
  loading.value = true;
  try {
    data.value = await loadHome();
    setPreviewFeatures(data.value.summary.previewFeatures);
    grants.value = data.value.grants;
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    loading.value = false;
  }
}

async function runAssessment() {
  running.value = true;
  try {
    const r = await api.runAssessment();
    notification.success(t("SECURITY_POSTURE.OVERVIEW.ASSESSED_NOTIFICATION", { score: r.score, opened: r.openedFindings, resolved: r.resolvedFindings }));
    await load();
  } catch (error) {
    notification.error(t("SECURITY_POSTURE.OVERVIEW.ASSESSMENT_FAILED", { error: (error as Error).message }));
  } finally {
    running.value = false;
  }
}

const checkedLine = computed(() => {
  const at = data.value?.summary.lastAssessment?.completedDate;
  return at ? t("SECURITY_POSTURE.HOME.CHECKED", { when: relative(at) }) : t("SECURITY_POSTURE.HOME.NOT_CHECKED");
});
const subtitle = computed(() => (data.value ? `${checkedLine.value} · ${data.value.summary.environment}` : ""));
const mode = computed(() => guardMode(data.value?.guard));

// ---- navigation -------------------------------------------------------------------------------------------------

const openFinding = (id: string) => openBlade({ name: "SecurityPostureFinding", param: id });
const openFindings = (options: Record<string, unknown>) => openBlade({ name: "SecurityPostureFindings", isWorkspace: true, options });
const openWorkspace = (name: string) => openBlade({ name, isWorkspace: true });
// a workspace with a blade open on it: the shell's navigator (the same one the demo tour uses) opens both at once
type Navigator = { openBlade(target: { route: string; workspace: string; blades?: { name: string; options?: unknown }[] }): void };
const nav = getCurrentInstance()?.appContext.config.globalProperties.$globalSearch as Navigator | undefined;
function openIn(route: string, workspace: string, name: string, options?: unknown) {
  if (nav) nav.openBlade({ route, workspace, blades: [{ name, options }] });
  else openWorkspace(workspace);
}
/** the Guard screen: the mode, who has access and the operators are all on it */
const openGuard = () => openWorkspace("SecurityPostureGuard");
const openSources = () => openIn("/security-rules", "SecurityPostureRules", "SecurityPostureRuleSources");
/** the Guard events the guard stopped, on the Guard screen */
const openBlocked = () => openIn("/security-guard", "SecurityPostureGuard", "SecurityPostureGuardEvents", { action: "Block" });

function tourSeen() {
  try {
    return localStorage.getItem(TOUR_KEY) === "1";
  } catch {
    return false;
  }
}
// ---- findings as a PDF for the team ----------------------------------------------------------------------------

const REPORT_KEY = "sp-report-shared";
function readFlag(key: string) {
  try {
    return localStorage.getItem(key) === "1";
  } catch {
    return false;
  }
}
const reportShared = ref(readFlag(REPORT_KEY));
async function downloadReport() {
  try {
    await printFindingsReport();
    reportShared.value = true;
    try {
      localStorage.setItem(REPORT_KEY, "1");
    } catch {
      // nothing to remember in a private window
    }
  } catch (error) {
    notification.error((error as Error).message);
  }
}

function takeTour() {
  try {
    localStorage.setItem(TOUR_KEY, "1");
  } catch {
    // nothing to remember in a private window
  }
  startTour();
}

// ---- 1. Setup ---------------------------------------------------------------------------------------------------

interface Task {
  id: string;
  title: string;
  detail?: string;
  done: boolean;
  optional?: boolean;
  /** keeps its button when done, e.g. the tour */
  repeatable?: boolean;
  action?: { label: string; run: () => void };
}
interface Stage {
  id: string;
  title: string;
  short: string;
  what: string;
  tasks: Task[];
  done: boolean;
}

const showRoleHelp = ref(false);
const showSetup = ref(false);

// The setup is open on the first visit in this browser and remembers the user's choice after that.
const SETUP_OPEN_KEY = "sp-setup-open";
function readSetupOpen() {
  try {
    const stored = localStorage.getItem(SETUP_OPEN_KEY);
    if (stored === null) {
      localStorage.setItem(SETUP_OPEN_KEY, "0");
      return true;
    }
    return stored === "1";
  } catch {
    return true;
  }
}
const setupOpen = ref(readSetupOpen());
function toggleSetup() {
  setupOpen.value = !setupOpen.value;
  try {
    localStorage.setItem(SETUP_OPEN_KEY, setupOpen.value ? "1" : "0");
  } catch {
    // a private window keeps nothing
  }
}
const pickedStage = ref<number>();

const stages = computed<Stage[]>(() => {
  const d = data.value;
  if (!d) return [];
  const advisory = d.sources.filter((s) => s.enabled && (s.kind === "Osv" || s.kind === "Kev" || s.kind === "GitHubAdvisories"));
  const advisoryOk = advisory.length > 0 && advisory.every((s) => s.lastCheckSucceeded !== false);
  const roles = d.roles;
  const operators = d.guard?.operators.length ?? 0;
  const trusted = d.guard?.trustedClients.length ?? 0;

  const list: Omit<Stage, "done">[] = [
    {
      id: "watch",
      title: t("SECURITY_POSTURE.HOME.STAGE_WATCH"),
      short: t("SECURITY_POSTURE.HOME.STAGE_WATCH_SHORT"),
      what: t("SECURITY_POSTURE.HOME.STAGE_WATCH_WHAT"),
      tasks: [
        {
          id: "tour",
          title: t("SECURITY_POSTURE.HOME.TASK_TOUR"),
          done: tourSeen(),
          optional: true,
          repeatable: true,
          action: { label: t("SECURITY_POSTURE.HOME.TAKE_TOUR"), run: takeTour },
        },
        {
          id: "scan",
          title: t("SECURITY_POSTURE.HOME.TASK_SCAN"),
          detail: d.summary.lastAssessment ? t("SECURITY_POSTURE.HOME.TASK_SCAN_DONE", { open: d.summary.openTotal, critical: d.summary.openBySeverity.Critical ?? 0 }) : undefined,
          done: !!d.summary.lastAssessment,
          action: { label: t("SECURITY_POSTURE.HOME.SCAN_NOW"), run: runAssessment },
        },
        {
          id: "sources",
          title: t("SECURITY_POSTURE.HOME.TASK_SOURCES"),
          detail: advisory.length ? advisory.map((s) => s.name).join(", ") : t("SECURITY_POSTURE.HOME.TASK_SOURCES_NONE"),
          done: advisoryOk,
          action: { label: t("SECURITY_POSTURE.HOME.OPEN_SOURCES"), run: openSources },
        },
        {
          id: "share",
          title: t("SECURITY_POSTURE.HOME.TASK_SHARE"),
          detail: t("SECURITY_POSTURE.HOME.TASK_SHARE_DETAIL"),
          done: reportShared.value,
          optional: true,
          action: { label: t("SECURITY_POSTURE.HOME.DOWNLOAD_PDF"), run: downloadReport },
        },
      ],
    },
    {
      id: "second",
      title: t("SECURITY_POSTURE.HOME.STAGE_SECOND"),
      short: t("SECURITY_POSTURE.HOME.STAGE_SECOND_SHORT"),
      what: t("SECURITY_POSTURE.HOME.STAGE_SECOND_WHAT"),
      tasks: [
        {
          id: "officer",
          title: t("SECURITY_POSTURE.HOME.TASK_OFFICER"),
          done: roles.officers >= 1,
          action: { label: t("SECURITY_POSTURE.HOME.HOW"), run: () => (showRoleHelp.value = true) },
        },
        {
          id: "approver",
          title: t("SECURITY_POSTURE.HOME.TASK_APPROVER"),
          detail: t("SECURITY_POSTURE.HOME.TASK_APPROVER_DETAIL"),
          done: roles.approvers >= 1 && roles.separateApprover && roles.rolesWithManageAndApprove === 0,
          action: { label: t("SECURITY_POSTURE.HOME.HOW"), run: () => (showRoleHelp.value = true) },
        },
      ],
    },
    {
      id: "guard",
      title: t("SECURITY_POSTURE.HOME.STAGE_GUARD"),
      short: t("SECURITY_POSTURE.HOME.STAGE_GUARD_SHORT"),
      what: t("SECURITY_POSTURE.HOME.STAGE_GUARD_WHAT"),
      tasks: [
        {
          id: "operators",
          title: t("SECURITY_POSTURE.HOME.TASK_OPERATORS"),
          detail: operators ? d.guard?.operators.join(", ") : undefined,
          done: operators > 0,
          action: { label: t("SECURITY_POSTURE.HOME.OPEN_GUARD"), run: openGuard },
        },
        {
          id: "trusted",
          title: t("SECURITY_POSTURE.HOME.TASK_TRUSTED"),
          detail: t("SECURITY_POSTURE.HOME.TASK_TRUSTED_DETAIL", { count: trusted }),
          done: trusted > 0,
          optional: true,
          action: { label: t("SECURITY_POSTURE.HOME.OPEN_GUARD"), run: openGuard },
        },
        {
          id: "protect",
          title: t("SECURITY_POSTURE.HOME.TASK_PROTECT"),
          done: mode.value === "Protect",
          action: { label: t("SECURITY_POSTURE.HOME.OPEN_GUARD"), run: openGuard },
        },
      ],
    },
  ];
  return list.map((s) => ({ ...s, done: s.tasks.every((x) => x.done || x.optional) }));
});

/** stage 2 (a separate approver) isn't done: in Protect, access and leaving Protect would have nobody to approve them */
const secondPersonMissing = computed(() => stages.value.some((s) => s.id === "second" && !s.done));

const currentStage = computed(() => {
  const i = stages.value.findIndex((s) => !s.done);
  return i < 0 ? stages.value.length - 1 : i;
});
const shownStage = computed(() => pickedStage.value ?? currentStage.value);
const setupDone = computed(() => stages.value.length > 0 && stages.value.every((s) => s.done));
/** a finished setup opened again with "show" is always expanded */
const setupExpanded = computed(() => setupOpen.value || setupDone.value);
/** required tasks only: an optional one (the tour, trusted clients) never holds the bar back */
const requiredTasks = computed(() => stages.value.flatMap((s) => s.tasks).filter((x) => !x.optional));
const tasksTotal = computed(() => requiredTasks.value.length);
const tasksDone = computed(() => requiredTasks.value.filter((x) => x.done).length);

// ---- 2. What needs this person ------------------------------------------------------------------------------------

interface Need {
  id: string;
  tone: "danger" | "warn" | "info" | "ok";
  icon: string;
  title: string;
  text?: string;
  action?: { label: string; run: () => void };
}

const meLine = computed(() => {
  const d = data.value;
  if (!d) return "";
  const parts = [d.me.userName ?? ""];
  if (hasAccess("security-posture:manage")) parts.push(t("SECURITY_POSTURE.HOME.ME_OFFICER"));
  if (hasAccess("security-posture:approve")) parts.push(t("SECURITY_POSTURE.HOME.ME_APPROVER"));
  return parts.filter(Boolean).join(" · ");
});

const needs = computed<Need[]>(() => {
  const d = data.value;
  if (!d) return [];
  const me = d.me.userName?.toLowerCase();
  const mine = (by: string) => !!me && by.toLowerCase() === me;
  const all = [...d.pendingChanges, ...d.pendingRisks, ...d.pendingGuard];
  // a temporary approver sees what waits too; the server decides which of it the grant covers
  const forMe = hasAccess("security-posture:approve") || d.setup.myGrant ? all.filter((x) => !mine(x.requestedBy)) : [];
  const myRequests = all.filter((x) => mine(x.requestedBy));
  const overdue = previewFeatures.value ? d.mine.filter((f) => f.isPastDue) : d.open.filter((f) => f.isPastDue);
  const list: Need[] = [];

  // Security Guard: emergency access is the first thing to look at; it is how an incident, or a stolen session, looks
  const access = d.guard?.activeAccess ?? [];
  const emergency = access.filter((a) => a.emergency);
  if (emergency.length) {
    list.push({
      id: "guard-emergency",
      tone: "danger",
      icon: "lucide-siren",
      title: t("SECURITY_POSTURE.GUARD.STEP_EMERGENCY_TITLE", { users: emergency.flatMap((a) => a.users).join(", ") }),
      text: t("SECURITY_POSTURE.HOME.NEED_EMERGENCY_TEXT", { date: formatDateTime(emergency[0].until) }),
      action: { label: t("SECURITY_POSTURE.HOME.OPEN_GUARD"), run: openGuard },
    });
  }

  const noApprover = d.roles.approvers === 0 || !d.roles.separateApprover;
  if (noApprover && grants.value.length === 0 && setupDone.value) {
    list.push({
      id: "solo",
      tone: "danger",
      icon: "lucide-user-x",
      title: t("SECURITY_POSTURE.HOME.NEED_SOLO"),
      text: t("SECURITY_POSTURE.HOME.NEED_SOLO_TEXT", { count: myRequests.length }),
      action: {
        label: t("SECURITY_POSTURE.HOME.NEED_SOLO_ACTION"),
        run: () => {
          pickedStage.value = 1;
          showSetup.value = true;
          setupOpen.value = true;
          showRoleHelp.value = true;
        },
      },
    });
  }
  if (forMe.length) {
    list.push({
      id: "decide",
      tone: "warn",
      icon: "lucide-badge-check",
      title: t("SECURITY_POSTURE.HOME.NEED_DECIDE", { count: forMe.length }),
      text: t("SECURITY_POSTURE.HOME.NEED_DECIDE_TEXT"),
      action: { label: t("SECURITY_POSTURE.HOME.OPEN"), run: () => openWorkspace("SecurityPostureApprovals") },
    });
  }
  const blocked = d.guard?.lastWeek?.Block ?? 0;
  if (blocked) {
    list.push({
      id: "guard-blocked",
      tone: "warn",
      icon: "lucide-ban",
      title: t("SECURITY_POSTURE.GUARD.STEP_BLOCKED_TITLE", { count: blocked }),
      text: t("SECURITY_POSTURE.GUARD.STEP_BLOCKED_TEXT"),
      action: { label: t("SECURITY_POSTURE.GUARD.STEP_BLOCKED_ACTION"), run: openBlocked },
    });
  }
  const critical = d.summary.openBySeverity?.Critical ?? 0;
  const high = d.summary.openBySeverity?.High ?? 0;
  if (critical) {
    list.push({
      id: "critical",
      tone: "danger",
      icon: "lucide-octagon-alert",
      title: t("SECURITY_POSTURE.HOME.NEED_CRITICAL", { count: critical }),
      text: t("SECURITY_POSTURE.HOME.NEED_CRITICAL_TEXT"),
      action: { label: t("SECURITY_POSTURE.HOME.OPEN"), run: () => openFindings({ severity: "Critical" }) },
    });
  }
  if (high) {
    list.push({
      id: "high",
      tone: "warn",
      icon: "lucide-triangle-alert",
      title: t("SECURITY_POSTURE.HOME.NEED_HIGH", { count: high }),
      text: t("SECURITY_POSTURE.HOME.NEED_HIGH_TEXT"),
      action: { label: t("SECURITY_POSTURE.HOME.OPEN"), run: () => openFindings({ severity: "High" }) },
    });
  }
  // vulnerable packages: one row per component to update (the platform, a module, the .NET runtime), most urgent first
  for (const g of vulnGroups.value.slice(0, 3)) {
    const name = componentName(g.component);
    const names = g.items.slice(0, 2).map((v) => v.name).join(", ") + (g.items.length > 2 ? ` · ${t("SECURITY_POSTURE.HOME.VULNS_MORE", { count: g.items.length - 2 })}` : "");
    const title =
      g.status === "available"
        ? t("SECURITY_POSTURE.HOME.VULN_UPDATE", { component: name, version: g.version ?? "" })
        : g.status === "hosting"
          ? g.version
            ? t("SECURITY_POSTURE.HOME.VULN_UPDATE_DOTNET", { version: g.version })
            : t("SECURITY_POSTURE.HOME.VULN_IN", { component: name, count: g.items.length })
          : t("SECURITY_POSTURE.HOME.VULN_IN", { component: name, count: g.items.length });
    const fixedCount = g.fixed;
    const why =
      g.status === "available"
        ? t("SECURITY_POSTURE.HOME.VULN_FIXES", { count: fixedCount }) + (g.unfixed ? ` ${t("SECURITY_POSTURE.HOME.VULN_FIXES_REST", { count: g.unfixed })}` : "")
        : g.status === "waiting"
          ? t("SECURITY_POSTURE.HOME.VULN_WAITING")
          : g.status === "author"
            ? t("SECURITY_POSTURE.HOME.VULN_AUTHOR")
            : t("SECURITY_POSTURE.HOME.VULN_HOSTING");
    list.push({
      id: `vulns-${g.key}`,
      tone: g.exploited || g.severity === "Critical" ? "danger" : g.severity === "High" ? "warn" : "info",
      icon: "lucide-package-x",
      title,
      text: `${why} ${names}`,
      action: { label: t("SECURITY_POSTURE.HOME.OPEN"), run: () => (g.items.length === 1 ? openFinding(g.items[0].id) : openFindings({ controlId: VULN_CONTROL })) },
    });
  }
  // owners are a preview feature
  const criticalNoOwner = previewFeatures.value ? d.open.filter((f) => f.severity === "Critical" && !f.ownerId).length : 0;
  if (criticalNoOwner && hasAccess("security-posture:remediate")) {
    list.push({
      id: "owners",
      tone: "info",
      icon: "lucide-user-plus",
      title: t("SECURITY_POSTURE.HOME.NEED_OWNERS", { count: criticalNoOwner }),
      action: { label: t("SECURITY_POSTURE.HOME.ASSIGN"), run: () => openFindings({ severity: "Critical" }) },
    });
  }
  if (overdue.length) {
    list.push({
      id: "overdue",
      tone: "warn",
      icon: "lucide-clock-alert",
      title: t(previewFeatures.value ? "SECURITY_POSTURE.HOME.NEED_OVERDUE" : "SECURITY_POSTURE.HOME.NEED_OVERDUE_ALL", { count: overdue.length }),
      action: previewFeatures.value
        ? { label: t("SECURITY_POSTURE.HOME.OPEN"), run: () => openWorkspace("SecurityPostureMyFindings") }
        : { label: t("SECURITY_POSTURE.HOME.OPEN"), run: () => openFindings({ pastDue: true }) },
    });
  }
  if (d.regressed.length) {
    list.push({
      id: "back",
      tone: "warn",
      icon: "lucide-rotate-ccw",
      title: t("SECURITY_POSTURE.HOME.NEED_BACK", { count: d.regressed.length }),
      action: { label: t("SECURITY_POSTURE.HOME.OPEN"), run: () => openFindings({ state: "Regressed" }) },
    });
  }
  if (myRequests.length && !noApprover) {
    list.push({
      id: "mine",
      tone: "info",
      icon: "lucide-hourglass",
      title: t("SECURITY_POSTURE.HOME.NEED_MINE", { count: myRequests.length }),
      text: t("SECURITY_POSTURE.HOME.NEED_MINE_TEXT"),
    });
  }
  if (d.summary.ruleUpdatesWaiting) {
    list.push({
      id: "updates",
      tone: "info",
      icon: "lucide-refresh-cw",
      title: t("SECURITY_POSTURE.HOME.NEED_UPDATES", { count: d.summary.ruleUpdatesWaiting }),
      action: { label: t("SECURITY_POSTURE.HOME.OPEN"), run: () => openWorkspace("SecurityPostureRules") },
    });
  }
  // who can make risky changes right now: a line for the picture, shown even when the list is full
  const temporary = access.filter((a) => !a.emergency);
  let temporaryNeed: Need | undefined;
  if (temporary.length) {
    const until = temporary.map((a) => a.until ?? "").filter(Boolean).sort()[0];
    temporaryNeed = {
      id: "guard-temporary",
      tone: "info",
      icon: "lucide-user-cog",
      title: t("SECURITY_POSTURE.HOME.NEED_TEMP_OPERATORS", { users: [...new Set(temporary.flatMap((a) => a.users))].join(", ") }),
      text: t("SECURITY_POSTURE.HOME.NEED_TEMP_OPERATORS_TEXT", { date: formatDateTime(until) }),
      action: { label: t("SECURITY_POSTURE.HOME.OPEN_GUARD"), run: openGuard },
    };
  }
  const soon = grants.value.filter((g) => new Date(g.validUntil).getTime() - Date.now() < 2 * 86_400_000);
  if (soon.length) {
    list.push({
      id: "grant-ends",
      tone: "info",
      icon: "lucide-calendar-clock",
      title: t("SECURITY_POSTURE.HOME.NEED_GRANT_ENDS", { user: soon[0].userName, date: formatDate(soon[0].validUntil) }),
    });
  }
  // setup still to do: its next step is the next thing to do, so the list is never "all quiet" before it is done
  const nextTask = setupDone.value ? undefined : stages.value[currentStage.value]?.tasks.find((x) => !x.done && !x.optional);
  if (nextTask) {
    list.push({
      id: "setup-next",
      tone: "info",
      icon: "lucide-list-checks",
      title: nextTask.title,
      text: t("SECURITY_POSTURE.HOME.NEED_SETUP_NEXT", { stage: stages.value[currentStage.value].title, n: currentStage.value + 1, total: stages.value.length }),
      action: nextTask.action,
    });
  }
  if (!list.length) {
    list.push({ id: "quiet", tone: "ok", icon: "lucide-circle-check", title: t("SECURITY_POSTURE.HOME.NEED_QUIET"), text: t("SECURITY_POSTURE.HOME.NEED_QUIET_TEXT") });
  }
  const shown = list.slice(0, 6);
  if (temporaryNeed) {
    shown.push(temporaryNeed);
  }
  return shown;
});

// ---- Vulnerable packages ----------------------------------------------------------------------------------------------

const SEVERITY_RANK: Record<string, number> = { Critical: 4, High: 3, Medium: 2, Low: 1 };

/** open findings of the package check, exploited and most severe first, each with the version to update to */
const vulnerable = computed(() => {
  const d = data.value;
  if (!d) return [];
  return d.open
    .filter((f) => f.controlId === VULN_CONTROL)
    .sort((a, b) => Number(b.exploited) - Number(a.exploited) || (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0))
    .map((f) => {
      const e = f.evidence ?? {};
      const pkg = typeof e.package === "string" ? e.package : undefined;
      const version = typeof e.installedVersion === "string" ? e.installedVersion : undefined;
      const fixedIn = typeof e.fixedIn === "string" ? e.fixedIn : undefined;
      return {
        id: f.id,
        severity: f.severity,
        exploited: f.exploited,
        name: pkg ? `${pkg} ${version ?? ""}`.trim() : f.assetName,
        fixedIn,
        plan: fixPlanOf(f),
      };
    });
});

/** vulnerable packages grouped by what fixes them: the same component and the same release */
const versionDesc = (a?: string, b?: string) => {
  const pa = (a ?? "0").split(".").map(Number), pb = (b ?? "0").split(".").map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pb[i] ?? 0) - (pa[i] ?? 0);
  return 0;
};

/** vulnerable packages by what fixes them: one group per component, with the newest fixed release among them */
const vulnGroups = computed(() => {
  type Group = { key: string; component: string; status: string; version?: string; severity: string; exploited: boolean; items: typeof vulnerable.value; unfixed: number; fixed: number };
  const groups = new Map<string, Group>();
  for (const v of vulnerable.value) {
    const component = v.plan?.component ?? "platform";
    const g = groups.get(component) ?? { key: component, component, status: v.plan?.status ?? "waiting", severity: v.severity, exploited: false, items: [], unfixed: 0, fixed: 0 };
    g.items.push(v);
    g.exploited ||= v.exploited;
    if ((SEVERITY_RANK[v.severity] ?? 0) > (SEVERITY_RANK[g.severity] ?? 0)) g.severity = v.severity;
    if (v.plan?.status === "available" || v.plan?.status === "hosting") {
      if (v.plan.version && versionDesc(v.plan.version, g.version) < 0) g.version = v.plan.version;
      g.status = v.plan.status;
      g.fixed++;
      if (v.plan.openAdvisory) g.unfixed++; // the update leaves one of its advisories open
    } else g.unfixed++;
    groups.set(component, g);
  }
  return [...groups.values()].sort((a, b) => Number(b.exploited) - Number(a.exploited) || (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0));
});

// ---- 3. Start here ------------------------------------------------------------------------------------------------

const IMPACT_KEYS = { none: "IMPACT_NONE", admins: "IMPACT_ADMINS", everyone: "IMPACT_EVERYONE" } as const;

const startHere = computed(() => {
  const d = data.value;
  if (!d) return [];
  const byControl = new Map(d.open.map((f) => [f.controlId, f]));
  const seen = new Set<string>();
  const items: { id: string; findingId: string; title: string; severity?: Severity; points?: number; combo?: boolean; impact?: string; checked?: string }[] = [];
  for (const c of d.combos) {
    const a = byControl.get(c.controls[0]);
    const b = byControl.get(c.controls[1]);
    // each finding once, and at most two pairs, so a fix that adds the most points still makes the list
    if (!a || !b || seen.has(a.id) || seen.has(b.id) || items.length >= 2) continue;
    const title = c.textKey ? t(`SECURITY_POSTURE.HOME.${c.textKey}`) : c.text;
    items.push({ id: c.id, findingId: a.id, title, severity: "Critical", combo: true, checked: relative(a.lastSeenDate) });
    seen.add(a.id);
    seen.add(b.id);
    seen.add(a.controlId);
    seen.add(b.controlId);
  }
  for (const a of d.summary.topActions) {
    if (items.length >= 3) break;
    // one line per rule: two OAuth apps failing the same rule are one fix to explain
    if (seen.has(a.findingId) || seen.has(a.controlId)) continue;
    seen.add(a.controlId);
    const f = d.open.find((x) => x.id === a.findingId);
    const impact = d.impacts.get(a.controlId);
    items.push({
      id: a.findingId,
      findingId: a.findingId,
      title: a.title,
      severity: a.severity,
      points: a.points,
      impact: impact ? t(`SECURITY_POSTURE.HOME.${IMPACT_KEYS[impact]}`) : undefined,
      checked: f ? relative(f.lastSeenDate) : undefined,
    });
  }
  return items.slice(0, 3);
});

// ---- 5. Approvers ---------------------------------------------------------------------------------------------------

const grants = ref<ApproverGrant[]>([]);
const grantSaving = ref(false);
const grantOpen = ref(false);
const grantUser = ref<string | number | Date | null | undefined>("");
const grantDays = ref<string | number | Date | null | undefined>(7);
const grantReason = ref<string | number | Date | null | undefined>("");
const grantError = ref<string>();

const approversLine = computed(() => {
  const r = data.value?.roles;
  if (!r) return "";
  const base =
    r.approvers === 0
      ? t("SECURITY_POSTURE.HOME.APPROVERS_NONE")
      : r.separateApprover
        ? t("SECURITY_POSTURE.HOME.APPROVERS_OK")
        : t("SECURITY_POSTURE.HOME.APPROVERS_SAME");
  return grants.value.length ? `${base} ${t("SECURITY_POSTURE.HOME.APPROVERS_PLUS_GRANTS", { count: grants.value.length })}` : base;
});

async function addGrant() {
  const user = String(grantUser.value ?? "").trim();
  const reason = String(grantReason.value ?? "").trim();
  const days = Number(grantDays.value);
  if (!user || !reason) {
    grantError.value = t("SECURITY_POSTURE.HOME.GRANT_ERROR_FIELDS");
    return;
  }
  if (!Number.isInteger(days) || days < 1 || days > MAX_GRANT_DAYS) {
    grantError.value = t("SECURITY_POSTURE.HOME.GRANT_ERROR_DAYS", { max: MAX_GRANT_DAYS });
    return;
  }
  if (data.value?.me.userName && user.toLowerCase() === data.value.me.userName.toLowerCase()) {
    grantError.value = t("SECURITY_POSTURE.HOME.GRANT_ERROR_SELF");
    return;
  }
  grantError.value = undefined;
  grantSaving.value = true;
  try {
    // the form takes a user name; the server wants the id
    const found = (await api.owners(user)).find((o) => o.userName.toLowerCase() === user.toLowerCase());
    if (!found) {
      grantError.value = t("SECURITY_POSTURE.HOME.GRANT_ERROR_USER", { user });
      return;
    }
    const grant = await api.grantApprover({ userId: found.id, days, reason });
    grants.value = [...grants.value.filter((g) => g.userId !== grant.userId), grant];
    grantOpen.value = false;
    grantUser.value = "";
    grantReason.value = "";
    notification.success(t("SECURITY_POSTURE.HOME.GRANT_SAVED", { user: grant.userName, date: formatDate(grant.validUntil) }));
  } catch (e) {
    grantError.value = (e as Error).message;
  } finally {
    grantSaving.value = false;
  }
}

async function revokeGrant(id: string) {
  try {
    await api.revokeApprover(id);
    grants.value = grants.value.filter((g) => g.id !== id);
  } catch (e) {
    notification.error((e as Error).message);
  }
}

// ---- 6. State ---------------------------------------------------------------------------------------------------

const deltaText = computed(() => {
  const dlt = data.value?.summary.scoreDelta ?? 0;
  if (dlt > 0) return t("SECURITY_POSTURE.OVERVIEW.DELTA_UP", { points: dlt });
  if (dlt < 0) return t("SECURITY_POSTURE.OVERVIEW.DELTA_DOWN", { points: Math.abs(dlt) });
  return t("SECURITY_POSTURE.OVERVIEW.DELTA_NONE");
});
const deltaClass = computed(() => {
  const dlt = data.value?.summary.scoreDelta ?? 0;
  return dlt > 0 ? "sp-hn-up" : dlt < 0 ? "sp-hn-down" : "sp-note";
});

const stateChips = computed(() => {
  const s = data.value?.summary;
  if (!s) return [];
  const critical = s.openBySeverity.Critical ?? 0;
  const high = s.openBySeverity.High ?? 0;
  return [
    { id: "critical", tone: "danger", value: critical, zero: !critical, label: t("SECURITY_POSTURE.HOME.CHIP_CRITICAL"), open: () => openFindings({ severity: "Critical" }) },
    { id: "high", tone: "warn", value: high, zero: !high, label: t("SECURITY_POSTURE.HOME.CHIP_HIGH"), open: () => openFindings({ severity: "High" }) },
    { id: "late", tone: "warn", value: s.pastDue, zero: !s.pastDue, label: t("SECURITY_POSTURE.HOME.CHIP_LATE"), open: () => openFindings({ pastDue: true }) },
  ];
});

const openCategories = computed(() => [...(data.value?.summary.categories ?? [])].filter((c) => c.open > 0).sort((a, b) => b.critical - a.critical || b.open - a.open));
const passingCategories = computed(() => (data.value?.summary.categories ?? []).filter((c) => c.open === 0).length);

const toolbar = computed<IBladeToolbar[]>(() => [
  {
    id: "scan",
    title: t("SECURITY_POSTURE.HOME.SCAN_NOW"),
    icon: "lucide-play",
    loading: running.value,
    disabled: running.value || !hasAccess("security-posture:assess"),
    clickHandler: runAssessment,
  },
  {
    id: "history",
    title: t("SECURITY_POSTURE.HISTORY.TITLE"),
    icon: "lucide-history",
    clickHandler: () => openBlade({ name: "SecurityPostureAssessments" }),
  },
  {
    id: "pdf",
    title: t("SECURITY_POSTURE.HOME.DOWNLOAD_PDF"),
    icon: "lucide-file-down",
    disabled: !data.value,
    clickHandler: downloadReport,
  },
]);

onMounted(load);
useRefreshOnReturn(load);
</script>

<style lang="scss">
@use "../styles/shared";

// Security posture home. Admin Shell tokens only (--neutrals-*, --primary-*, --success-*, --warning-*,
// --danger-*, --additional-50), so light and dark themes both work. Spacing: 4 / 8 / 12 / 16.
// The shell resets <button> padding with [dir] button, so every clickable card here is styled as [dir] .x too.

.sp-hn {
  --hn-surface: var(--additional-50, #fff);
  --hn-subtle: var(--neutrals-50, #fafafa);
  // the shell's own border token: visible on cards in both themes
  --hn-border: var(--surface-border, var(--neutrals-200, #e5e7eb));
  --hn-text: var(--neutrals-900, #111827);
  --hn-text-2: var(--neutrals-600, #4b5563);
  --hn-text-3: var(--neutrals-500, #6b7280);
  --hn-focus: var(--primary-500, #319ed4);

  gap: 16px;

  .sp-panel {
    gap: 12px;
  }

  .sp-panel__header {
    align-items: baseline;
    gap: 8px 12px;
    flex-wrap: wrap;
  }
}

.sp-hn-self-start {
  align-self: flex-start;
}


// ---- Setup ------------------------------------------------------------------------------------------------------

.sp-hn-progress {
  height: 6px;
  border-radius: 3px;
  background: var(--neutrals-100, #f3f4f6);
  overflow: hidden;

  span {
    display: block;
    height: 100%;
    border-radius: inherit;
    background: var(--success-500, #4a9b69);
    transition: width 0.3s ease;
  }

  &__text {
    margin-top: -4px;
  }
}

.sp-hn-stages {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 8px;
  margin: 0;
  padding: 0;
  list-style: none;

  @container (max-width: 560px) {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

[dir] .sp-hn-stage,
.sp-hn-stage {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  width: 100%;
  height: 100%;
  padding: 12px;
  border: 1px solid var(--hn-border);
  border-radius: 8px;
  background: var(--hn-subtle);
  text-align: start;
  font: inherit;
  color: var(--hn-text);
  cursor: pointer;
  transition: border-color 0.15s ease;

  &:hover {
    border-color: var(--primary-300, #8cc8e6);
  }

  &:focus-visible {
    outline: 2px solid var(--hn-focus);
    outline-offset: 2px;
  }

  &.is-done {
    border-color: var(--success-100, #cfe8d8);
    background: var(--success-50, #ecf7f0);
  }

  &.is-now {
    border-color: var(--primary-500, #319ed4);
    background: var(--hn-surface);
    box-shadow: 0 0 0 1px var(--primary-500, #319ed4);
  }
}

.sp-hn-stage__num {
  flex: none;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 22px;
  height: 22px;
  border-radius: 50%;
  background: var(--neutrals-200, #e5e7eb);
  font-size: 12px;
  font-weight: 600;
  color: var(--hn-text);

  .is-done & {
    background: var(--success-500, #4a9b69);
    color: #fff;
  }

  .is-current & {
    background: var(--primary-500, #319ed4);
    color: #fff;
  }
}

.sp-hn-stage__text {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
  font-size: 12px;
  line-height: 1.4;
  color: var(--hn-text-2);

  b {
    font-size: 13px;
    font-weight: 600;
    line-height: 22px;
    color: var(--hn-text);
  }

  // a done stage needs only its name on a narrow blade
  @container (max-width: 560px) {
    .is-done:not(.is-now) & span {
      display: none;
    }
  }
}

.sp-hn-stage-body {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.sp-hn-stage-body__what {
  margin: 0;
  font-size: 13px;
  line-height: 1.5;
  color: var(--hn-text-2);
}

.sp-hn-stage-body__warn {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px 8px;
  margin: 0;
  padding: 8px 10px;
  border-radius: 8px;
  background: var(--color-warning-50, #fef7ec);
  color: var(--color-warning-700, #b5751a);
  font-size: 13px;
  line-height: 1.45;

  > span {
    flex: 1 1 220px;
    min-width: 0;
  }
}

.sp-hn-help {
  padding: 12px 16px;
  border-radius: 8px;
  background: var(--primary-50, #eef7fc);
  font-size: 13px;
  line-height: 1.5;
  color: var(--hn-text);

  p {
    margin: 0 0 8px;
  }

  dl {
    display: grid;
    grid-template-columns: max-content minmax(0, 1fr);
    gap: 4px 12px;
    margin: 0 0 8px;

    @container (max-width: 480px) {
      grid-template-columns: minmax(0, 1fr);
    }
  }

  dt {
    font-weight: 600;
  }

  dd {
    margin: 0 0 4px;
  }

  code {
    overflow-wrap: anywhere;
  }
}

.sp-hn-setup {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding-top: 16px;
  border-top: 1px solid var(--hn-border);

  &__header {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    width: 100%;
    background: none;
    border: 0;
    color: inherit;
    font: inherit;
    text-align: start;
    cursor: pointer;

    h4 {
      margin: 0;
      font-size: 14px;
      font-weight: 600;
    }

    .sp-note {
      margin-inline-start: auto;
    }

    &:focus-visible {
      outline: 2px solid var(--hn-focus);
      outline-offset: 2px;
      border-radius: 4px;
    }
  }

  &__chevron {
    color: var(--hn-text-3);
  }
}

[dir] .sp-hn-setup__header,
.sp-hn-setup__header {
  padding: 0;
}

[dir] .sp-hn-setup-done,
.sp-hn-setup-done {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  align-self: flex-start;
  min-height: 32px;
  padding: 0 12px;
  border: 1px solid var(--success-100, #cfe8d8);
  border-radius: 999px;
  background: var(--success-50, #ecf7f0);
  font: inherit;
  font-size: 13px;
  color: var(--success-700, #2b6141);
  cursor: pointer;
}

// ---- Rows: tasks, what needs you, approvers — icon · text · action, one layout everywhere -------------------------

.sp-hn-tasks,
.sp-hn-needs,
.sp-hn-grants,
.sp-hn-back {
  display: flex;
  flex-direction: column;
  margin: 0;
  padding: 0;
  list-style: none;
}

.sp-hn-needs,
.sp-hn-grants,
.sp-hn-back {
  gap: 8px;
}

.sp-hn-row {
  display: grid;
  grid-template-columns: 20px minmax(0, 1fr) auto;
  align-items: center;
  column-gap: 12px;
  row-gap: 8px;
  min-height: 56px;
  padding: 10px 0;

  & + & {
    border-top: 1px solid var(--neutrals-100, #f3f4f6);
  }

  // in a card (what needs you, approvers) each row is its own box
  &--card {
    padding: 10px 12px;
    border: 1px solid var(--hn-border);
    border-radius: 8px;
    background: var(--hn-surface);

    & + & {
      border-top: 1px solid var(--hn-border);
    }
  }

  &__icon {
    color: var(--hn-text-3);
  }

  &__text {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
    font-size: 13px;
    line-height: 1.45;
    color: var(--hn-text-2);

    b {
      font-size: 14px;
      font-weight: 600;
      color: var(--hn-text);
    }

  }

  &__action {
    justify-self: end;
  }

  // a narrow blade: the action goes under the text, lined up with it
  @container (max-width: 480px) {
    grid-template-columns: 20px minmax(0, 1fr);

    &__action {
      grid-column: 2;
      justify-self: start;
    }
  }

  &.is-done .sp-hn-row__icon {
    color: var(--success-500, #4a9b69);
  }

  &.is-done .sp-hn-row__text b {
    font-weight: 500;
    color: var(--hn-text-2);
  }

  &.is-danger {
    border-color: var(--danger-100, #fbd5d5);
    background: var(--danger-50, #fff1f1);

    .sp-hn-row__icon {
      color: var(--danger-500, #ff4a4a);
    }
  }

  &.is-warn {
    border-color: var(--warning-100, #fbe7c0);
    background: var(--warning-50, #fdf6e7);

    .sp-hn-row__icon {
      color: var(--warning-500, #f5a524);
    }
  }

  &.is-info .sp-hn-row__icon {
    color: var(--primary-500, #319ed4);
  }

  &.is-ok .sp-hn-row__icon {
    color: var(--success-500, #4a9b69);
  }
}

// ---- Start here ---------------------------------------------------------------------------------------------------

.sp-hn-start {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 8px;
  margin: 0;
  padding: 0;
  list-style: none;

  @container (max-width: 640px) {
    grid-template-columns: minmax(0, 1fr);
  }
}

[dir] .sp-hn-start__item,
.sp-hn-start__item {
  display: flex;
  flex-direction: column;
  gap: 8px;
  width: 100%;
  height: 100%;
  padding: 12px;
  border: 1px solid var(--hn-border);
  border-radius: 8px;
  background: var(--hn-surface);
  text-align: start;
  font: inherit;
  color: var(--hn-text);
  cursor: pointer;
  transition: border-color 0.15s ease;

  &:hover {
    border-color: var(--primary-300, #8cc8e6);
  }

  &:focus-visible {
    outline: 2px solid var(--hn-focus);
    outline-offset: 2px;
  }

  &.is-active {
    border-color: var(--primary-500, #319ed4);
    background: var(--primary-50, #eef7fc);
  }
}

.sp-hn-start__head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  min-height: 24px;
}

.sp-hn-start__title {
  font-size: 14px;
  font-weight: 600;
  line-height: 1.4;
}

.sp-hn-start__meta {
  display: flex;
  flex-direction: column;
  gap: 2px;
  margin-top: auto;
  font-size: 12px;
  color: var(--hn-text-2);
}

.sp-hn-points {
  margin-inline-start: auto;
  font-size: 14px;
  font-weight: 600;
  color: var(--success-700, #2b6141);
}

// ---- Came back -----------------------------------------------------------------------------------------------------

[dir] .sp-hn-back__item,
.sp-hn-back__item {
  display: flex;
  flex-direction: column;
  gap: 2px;
  width: 100%;
  padding: 10px 12px;
  border: 1px solid var(--hn-border);
  border-radius: 8px;
  background: var(--hn-surface);
  text-align: start;
  font: inherit;
  font-size: 13px;
  color: var(--hn-text-2);
  cursor: pointer;

  b {
    font-size: 14px;
    color: var(--hn-text);
  }
}

// ---- Who can approve -----------------------------------------------------------------------------------------------

.sp-hn-approvers-line {
  margin: 0;
  font-size: 13px;
  color: var(--hn-text-2);
}

.sp-hn-grant-form {
  display: grid;
  grid-template-columns: minmax(0, 2fr) minmax(0, 1fr);
  gap: 12px;
  padding: 12px;
  border: 1px solid var(--hn-border);
  border-radius: 8px;
  background: var(--hn-subtle);

  &__wide {
    grid-column: 1 / -1;
  }

  .sp-note {
    margin: 0;
  }

  @container (max-width: 480px) {
    grid-template-columns: minmax(0, 1fr);
  }
}

.sp-hn-error {
  margin: 0;
  font-size: 13px;
  color: var(--danger-600, #ed2020);
}

// ---- State -----------------------------------------------------------------------------------------------------------

.sp-panel.sp-hn-state {
  display: flex;
  flex-direction: row;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px 16px;
}

.sp-hn-state__ring {
  flex: none;
  width: 88px;
}

.sp-hn-state__main {
  flex: 1 1 260px;
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
}

.sp-hn-state__head {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.sp-hn-state__title {
  margin: 0;
  font-size: 16px;
  font-weight: 600;
  line-height: 1.3;
  color: var(--hn-text);
}

.sp-hn-state__meta {
  display: flex;
  flex-wrap: wrap;
  gap: 0 6px;
  margin: 0;
  font-size: 13px;
  line-height: 1.4;
  color: var(--hn-text-2);
}

.sp-hn-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

[dir] .sp-hn-chip,
.sp-hn-chip {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  height: 28px;
  padding: 0 10px;
  border: 1px solid var(--hn-border);
  border-radius: 999px;
  background: var(--hn-surface);
  font: inherit;
  font-size: 13px;
  line-height: 1;
  color: var(--hn-text-2);
  cursor: pointer;

  // one size for the number and its label; the number stands out by weight and color only
  .sp-hn-chip__value {
    font-weight: 600;
    font-variant-numeric: tabular-nums;
    color: var(--hn-text);
  }

  &.is-danger:not(.is-zero) .sp-hn-chip__value {
    color: var(--danger-600, #ed2020);
  }

  &.is-warn:not(.is-zero) .sp-hn-chip__value {
    color: var(--warning-700, #8a5a07);
  }

  &.is-zero {
    color: var(--hn-text-3);

    .sp-hn-chip__value {
      color: var(--hn-text-3);
    }
  }

  // Security Guard's mode: a dot says whether it protects
  &--status {
    gap: 6px;
  }

  .sp-hn-chip__dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--hn-text-3);
  }

  &--status.is-ok .sp-hn-chip__dot {
    background: var(--success-500, #4a9b69);
  }

  &--status.is-warn .sp-hn-chip__dot {
    background: var(--warning-500, #f0ad4e);
  }

  &:hover {
    border-color: var(--primary-300, #8cc8e6);
  }

  &:focus-visible {
    outline: 2px solid var(--hn-focus);
    outline-offset: 2px;
  }
}

.sp-hn-cats {
  flex: 1 1 100%;
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0 16px;
  margin: 0;
  padding: 8px 0 0;
  border-top: 1px solid var(--neutrals-100, #f3f4f6);
  list-style: none;

  @container (max-width: 560px) {
    grid-template-columns: minmax(0, 1fr);
  }
}

[dir] .sp-hn-cat,
.sp-hn-cat {
  display: flex;
  align-items: center;
  gap: 8px;
  width: 100%;
  min-height: 36px;
  padding: 0 8px;
  border: 0;
  border-radius: 6px;
  background: none;
  font: inherit;
  font-size: 13px;
  color: var(--hn-text);
  text-align: start;
  cursor: pointer;

  &:hover {
    background: var(--hn-subtle);
  }

  &:focus-visible {
    outline: 2px solid var(--hn-focus);
    outline-offset: -2px;
  }

  > .vc-icon,
  > [class*="icon"] {
    color: var(--hn-text-3);
  }
}

.sp-hn-cat__name {
  flex: 1 1 auto;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.sp-hn-cat__bar {
  // on a phone the name needs the room more than the bar
  @container (max-width: 420px) {
    display: none;
  }

  flex: none;
  width: 56px;
  height: 6px;
  border-radius: 3px;
  background: var(--neutrals-200, #e5e7eb);
  overflow: hidden;

  span {
    display: block;
    height: 100%;
    background: var(--success-500, #4a9b69);
  }
}

.sp-hn-cat__open {
  flex: none;
  min-width: 64px;
  text-align: end;
  white-space: nowrap;
  color: var(--warning-700, #8a5a07);

  &.is-critical {
    font-weight: 600;
    color: var(--danger-600, #ed2020);
  }
}

.sp-hn-cats-note {
  flex: 1 1 100%;
  margin: 0;
}

.sp-hn-up {
  color: var(--success-700, #2b6141);
}

.sp-hn-down {
  color: var(--danger-600, #ed2020);
}
</style>
