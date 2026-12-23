<template>
  <VcBlade
    :title="t('SECURITY_POSTURE.GUARD.TITLE')"
    :subtitle="subtitle"
    :toolbar-items="toolbar"
    :loading="loading"
    width="50%"
  >
    <VcContainer>
      <div class="sp-page sp-guard">
        <VcBanner
          v-if="loadError"
          variant="danger"
          icon="lucide-circle-alert"
        >
          {{ t("SECURITY_POSTURE.GUARD.LOAD_FAILED", { error: loadError }) }}
          <button
            type="button"
            class="sp-link"
            @click="load"
          >
            {{ t("SECURITY_POSTURE.OVERVIEW.TRY_AGAIN") }}
          </button>
        </VcBanner>

        <!-- 1. The mode: three cards, the one in force marked; picking another asks to confirm in a dialog -->
        <section
          v-if="status"
          class="sp-panel"
          data-tour="guard-modes"
        >
          <header class="sp-panel__header">
            <h3>{{ t("SECURITY_POSTURE.GUARD.MODE_TITLE") }}</h3>
          </header>
          <div
            class="sp-guard-modes"
            role="radiogroup"
            :aria-label="t('SECURITY_POSTURE.GUARD.MODE_TITLE')"
          >
            <button
              v-for="m in GUARD_MODES"
              :key="m"
              type="button"
              role="radio"
              class="sp-guard-mode"
              :class="[`sp-guard-mode--${m}`, { 'sp-guard-mode--current': m === mode, 'sp-guard-mode--chosen': dialogOpen && m === selected && m !== mode }]"
              :aria-checked="m === shown"
              :disabled="!canManage && m !== mode"
              @click="select(m)"
            >
              <span class="sp-guard-mode__head">
                <VcIcon
                  :icon="MODE_ICONS[m]"
                  size="s"
                />
                <span class="sp-guard-mode__name">{{ modeName(m) }}</span>
              </span>
              <span class="sp-guard-mode__text">{{ modeText(m) }}</span>
              <span class="sp-guard-mode__tags">
                <span
                  v-if="m === mode"
                  class="sp-guard-mode__tag"
                  >{{ t("SECURITY_POSTURE.GUARD.CURRENT") }}</span
                >
                <span
                  v-if="m === 'Protect'"
                  class="sp-guard-mode__tag sp-guard-mode__tag--muted"
                  >{{ t("SECURITY_POSTURE.GUARD.RECOMMENDED") }}</span
                >
                <span
                  v-if="pendingMode && requestedMode === m"
                  class="sp-guard-mode__tag sp-guard-mode__tag--pending"
                  >{{ t("SECURITY_POSTURE.GUARD.REQUESTED_TAG", { number: pendingMode.number }) }}</span
                >
              </span>
            </button>
          </div>

          <VcBanner
            v-if="modeOutcome"
            :variant="modeOutcome.tone"
            :icon="modeOutcome.tone === 'danger' ? 'lucide-circle-alert' : modeOutcome.tone === 'info' ? 'lucide-hourglass' : 'lucide-circle-check'"
          >
            {{ modeOutcome.text }}
          </VcBanner>

          <div
            v-if="pendingMode"
            class="sp-gp__pending"
          >
            <VcIcon
              icon="lucide-hourglass"
              size="s"
            />
            <span>{{ pendingLine(pendingMode) }}</span>
            <button
              type="button"
              class="sp-link"
              @click="openApprovals"
            >
              {{ t("SECURITY_POSTURE.GUARD.OPEN_APPROVALS") }}
            </button>
          </div>
          <p
            v-if="!canManage"
            class="sp-note"
          >
            {{ t("SECURITY_POSTURE.GUARD.MODE_READ_ONLY") }}
          </p>
        </section>

        <!-- 2. The last week in three counts; each opens the events with that outcome -->
        <section
          v-if="status"
          class="sp-panel"
        >
          <header class="sp-panel__header">
            <h3>{{ t("SECURITY_POSTURE.GUARD.LAST_WEEK") }}</h3>
            <button
              type="button"
              class="sp-link"
              @click="openEvents()"
            >
              {{ t("SECURITY_POSTURE.GUARD.ALL_EVENTS") }}
            </button>
          </header>
          <div
            class="sp-kpis sp-guard-kpis sp-guard-kpis--2"
            role="group"
            :aria-label="t('SECURITY_POSTURE.GUARD.STATS_LABEL')"
          >
            <button
              v-for="s in stats"
              :key="s.action"
              type="button"
              class="sp-kpi"
              :class="[`sp-kpi--${s.tone}`, { 'sp-kpi--zero': !s.value }]"
              @click="openEvents(s.action)"
            >
              <span class="sp-kpi__value">{{ s.value }}</span>
              <span class="sp-kpi__label">{{ s.label }}</span>
            </button>
          </div>
        </section>
        <!-- 3. What needs a person now, most urgent first, each with the step that settles it -->
        <!-- shown only when something needs a person: an empty "all quiet" panel says nothing -->
        <section
          v-if="status && steps.length"
          class="sp-panel"
          data-tour="guard-needs"
        >
          <header class="sp-panel__header">
            <h3>{{ t("SECURITY_POSTURE.GUARD.STEPS_TITLE") }}</h3>
          </header>
          <ul class="sp-gsteps">
            <li
              v-for="(s, i) in steps"
              :key="s.id"
              class="sp-gsteps__item"
              :class="`sp-gsteps__item--${s.tone}`"
            >
              <VcIcon
                class="sp-gsteps__icon"
                :icon="s.icon"
                size="m"
              />
              <span class="sp-gsteps__text">
                <b>{{ s.title }}</b>
                <span>{{ s.text }}</span>
                <button
                  v-if="s.link"
                  type="button"
                  class="sp-link sp-gsteps__link"
                  @click="s.link.run"
                >
                  {{ s.link.label }}
                </button>
              </span>
              <VcButton
                v-if="s.action"
                class="sp-gsteps__action"
                :variant="i === 0 && s.tone !== 'ok' ? 'primary' : 'outline'"
                @click="s.action.run"
                >{{ s.action.label }}</VcButton
              >
            </li>
          </ul>
        </section>

        <!-- 4. Operators: the people who may make risky changes in Protect. Permanent ones come from the server
             configuration; temporary ones are given here for a while. Trusted integrations live in Settings. -->
        <section
          v-if="status"
          ref="operatorsPanel"
          class="sp-panel sp-guard-operators"
          data-tour="guard-operators"
        >
          <header class="sp-panel__header">
            <h3>{{ t("SECURITY_POSTURE.GUARD.OPERATORS_TITLE") }}</h3>
          </header>
          <p class="sp-note">{{ t("SECURITY_POSTURE.GUARD.OPERATORS_NOTE") }}</p>

          <!-- Permanent: read-only, set in appsettings.json or an environment variable -->
          <div class="sp-guard-group">
            <h4 class="sp-guard-group__title">
              <VcIcon
                icon="lucide-lock"
                size="s"
              />
              {{ t("SECURITY_POSTURE.GUARD.PERMANENT_TITLE") }}
            </h4>
            <div class="sp-guard-names">
              <span
                v-for="name in status.operators"
                :key="name"
                class="sp-guard-name"
                >{{ name }}</span
              >
              <span
                v-if="!status.operators.length"
                :class="mode === 'Protect' ? 'sp-guard-missing' : 'sp-note'"
                >{{ mode === "Protect" ? t("SECURITY_POSTURE.GUARD.PERMANENT_NONE_PROTECT") : t("SECURITY_POSTURE.GUARD.PERMANENT_NONE") }}</span
              >
            </div>
            <!-- where they come from: folded, it is needed once, by whoever runs the server -->
            <details class="sp-guard-how">
              <summary>{{ t("SECURITY_POSTURE.GUARD.PERMANENT_HOW") }}</summary>
              <p class="sp-note">{{ t("SECURITY_POSTURE.GUARD.PERMANENT_NOTE") }}</p>
              <pre class="sp-guard-how__code">{{ PERMANENT_EXAMPLE }}</pre>
            </details>
          </div>

          <!-- Temporary: who may make risky changes until a time, with Revoke -->
          <div class="sp-guard-group">
            <h4 class="sp-guard-group__title">
              <VcIcon
                icon="lucide-timer"
                size="s"
              />
              {{ t("SECURITY_POSTURE.GUARD.TEMP_TITLE") }}
            </h4>
            <p class="sp-note">{{ t("SECURITY_POSTURE.GUARD.TEMP_NOTE") }}</p>
            <ul
              v-if="status.activeAccess.length"
              class="sp-guard-access"
            >
              <li
                v-for="a in status.activeAccess"
                :key="a.id"
                class="sp-guard-access__item"
                :class="{ 'sp-guard-access__item--emergency': a.emergency }"
              >
                <span class="sp-guard-access__main">
                  <span class="sp-guard-access__who">
                    <b>{{ a.users.join(", ") }}</b>
                    <span
                      v-if="a.emergency"
                      class="sp-tag sp-tag--danger"
                      >{{ t("SECURITY_POSTURE.GUARD.EMERGENCY_TAG") }}</span
                    >
                  </span>
                  <span class="sp-note">
                    {{ t("SECURITY_POSTURE.GUARD.ACCESS_UNTIL", { date: formatDateTime(a.until) }) }} ·
                    {{ t("SECURITY_POSTURE.GUARD.ACCESS_GIVEN_BY", { user: a.givenBy ?? "—" }) }} · {{ a.number }}
                  </span>
                  <span
                    v-if="a.reason"
                    class="sp-note"
                    >{{ t("SECURITY_POSTURE.GUARD.ACCESS_REASON", { reason: a.reason }) }}</span
                  >
                </span>
                <VcButton
                  v-if="canManage"
                  class="sp-guard-access__revoke"
                  variant="outline"
                  icon="lucide-x"
                  :loading="busy === a.id"
                  :disabled="!!busy"
                  @click="revoke(a)"
                  >{{ t("SECURITY_POSTURE.GUARD.REVOKE") }}</VcButton
                >
              </li>
            </ul>
            <EmptyState
              v-else
              icon="lucide-user-cog"
              :title="t('SECURITY_POSTURE.GUARD.TEMP_NONE')"
              :text="mode === 'Protect' && !status.operators.length ? t('SECURITY_POSTURE.GUARD.TEMP_NONE_NOBODY') : t('SECURITY_POSTURE.GUARD.TEMP_NONE_TEXT')"
            />
          </div>

          <div
            v-if="canAddTemp || canStop"
            class="sp-actions"
          >
            <VcButton
              v-if="canAddTemp"
              icon="lucide-user-plus"
              @click="openAccess"
              >{{ canGive ? t("SECURITY_POSTURE.GUARD.ADD_TEMP_OPERATOR") : t("SECURITY_POSTURE.GUARD.ASK_TEMP_OPERATOR") }}</VcButton
            >
            <!-- only Protect has temporary operators to end and work to stop -->
            <VcButton
              v-if="canStop"
              variant="danger"
              icon="lucide-octagon-alert"
              :loading="busy === 'stop'"
              :disabled="!!busy"
              @click="emergencyStop"
              >{{ t("SECURITY_POSTURE.GUARD.EMERGENCY_STOP") }}</VcButton
            >
          </div>
          <p
            v-if="canStop"
            class="sp-note"
          >
            {{ t("SECURITY_POSTURE.GUARD.EMERGENCY_STOP_NOTE") }}
          </p>

          <!-- trusted integrations: a setting; here only how many there are and where to change them -->
          <p
            class="sp-guard-trusted"
            :title="t('SECURITY_POSTURE.GUARD.TRUSTED_NOTE')"
          >
            <VcIcon
              icon="lucide-plug"
              size="s"
            />
            <span class="sp-guard-trusted__text">
              {{ t("SECURITY_POSTURE.GUARD.TRUSTED_LINE", { count: status.trustedClients.length }) }}
              <span
                v-if="status.trustedClients.length"
                class="sp-guard-trusted__names"
                >({{ status.trustedClients.join(", ") }})</span
              >
              ·
              <button
                v-if="canOpenSettings"
                type="button"
                class="sp-link"
                @click="openSettings"
              >
                {{ t("SECURITY_POSTURE.GUARD.TRUSTED_CHANGE") }}
              </button>
              <span
                v-else
                class="sp-note"
                >{{ t("SECURITY_POSTURE.GUARD.TRUSTED_WHERE") }}</span
              >
            </span>
          </p>
        </section>

        <!-- 6. What Security Guard watches: each rule and what it does in Protect; those that need access first -->
        <section
          v-if="status"
          class="sp-panel"
        >
          <header class="sp-panel__header">
            <h3>{{ t("SECURITY_POSTURE.GUARD.WATCHES_TITLE") }}</h3>
          </header>
          <p class="sp-note">{{ t("SECURITY_POSTURE.GUARD.WATCHES_NOTE") }}</p>
          <ul
            v-if="shownRules.length"
            class="sp-gwatch"
          >
            <li
              v-for="r in shownRules"
              :key="r.id"
              class="sp-gwatch__item"
            >
              <span class="sp-gwatch__title">{{ r.title || ruleKey(r.id) }}</span>
              <span
                class="sp-act"
                :class="ruleNeedsAccess(r) ? 'sp-act--RequireApproval' : 'sp-act--Notify'"
                >{{ ruleNeedsAccess(r) ? t("SECURITY_POSTURE.GUARD.PROTECT_ACCESS") : t("SECURITY_POSTURE.GUARD.PROTECT_NOTIFY") }}</span
              >
            </li>
          </ul>
          <EmptyState
            v-else
            icon="lucide-eye-off"
            :title="t('SECURITY_POSTURE.GUARD.WATCHES_EMPTY')"
            :text="t('SECURITY_POSTURE.GUARD.WATCHES_EMPTY_TEXT')"
          />
          <button
            v-if="rulesHidden || showAllRules"
            type="button"
            class="sp-link sp-gwatch__toggle"
            :aria-expanded="showAllRules"
            @click="showAllRules = !showAllRules"
          >
            {{ showAllRules ? t("SECURITY_POSTURE.GUARD.WATCHES_SHOW_ACCESS", { count: accessRules.length }) : t("SECURITY_POSTURE.GUARD.WATCHES_SHOW_ALL", { count: sortedRules.length }) }}
          </button>
        </section>
      </div>

      <!-- the switch of the mode: what it does to people, then confirm (or ask a second person when leaving Protect) -->
      <GuardModeDialog
        v-if="status && canManage"
        v-model="dialogOpen"
        :target="selected"
        :status="status"
        :can-give="canGive"
        @update:status="status = $event"
        @done="modeDone"
      />
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
// Security Guard: the mode, the last week, what needs a person, the operators (permanent from the server configuration,
// temporary given here) and what Security Guard watches. Switching the mode asks in a dialog; adding a temporary
// operator and the events open in their own blades; trusted integrations are a platform setting.
import { notification, useBlade, useBladeWidgets, usePermissions, usePopup, useUser, type IBladeToolbar } from "@vc-shell/framework";
import { VcBanner, VcBlade, VcButton, VcContainer, VcIcon } from "@vc-shell/framework/ui";
import { computed, onMounted, ref } from "vue";
import { api, GUARD_MODES, guardModeOf, type GuardAccess, type GuardAction, type GuardMode, type GuardRequest, type GuardStatus } from "../api";
import EmptyState from "../components/EmptyState.vue";
import GuardModeDialog from "../components/GuardModeDialog.vue";
import { formatDateTime, relative } from "../format";
import { MODE_ICONS, modeName, modeText, requestSummary, ruleKey, ruleNeedsAccess, sameUser } from "../guard-format";
import { t } from "../i18n";
import { useRefreshOnReturn } from "../refresh-on-return";

defineBlade({ url: "/security-guard", name: "SecurityPostureGuard", isWorkspace: true, permissions: ["security-posture:read"] });

const { openBlade, exposeToChildren } = useBlade();
const { hasAccess } = usePermissions();
const { user } = useUser();
const { showConfirmation } = usePopup();

const status = ref<GuardStatus>();
const loading = ref(false);
const loadError = ref<string>();
const busy = ref<string>();
const operatorsPanel = ref<HTMLElement>();
/** the pending Security Guard requests, to tell the ones this person can decide from their own; undefined when not loaded */
const pending = ref<GuardRequest[]>();

const canManage = computed(() => hasAccess("security-posture:manage"));
/** a security officer makes other people temporary operators at once */
const canGive = computed(() => canManage.value || hasAccess("security-posture:approve"));
/** Security Guard requests are decided by people with the approve permission */
const canApprove = computed(() => hasAccess("security-posture:approve"));
const me = computed(() => user.value?.userName);
/** a permanent operator (server configuration) needs no temporary rights */
const isPermanent = computed(() => !!status.value?.operators.some((o) => sameUser(o, me.value)));
/** an officer makes other people temporary operators; anyone else (not permanent) asks for themself */
const canAddTemp = computed(() => canGive.value || !isPermanent.value);
const mode = computed<GuardMode>(() => guardModeOf(status.value?.mode));
const pendingMode = computed(() => status.value?.pendingModeRequest ?? undefined);
const requestedMode = computed(() => (pendingMode.value ? guardModeOf(pendingMode.value.mode) : undefined));
/** outside Protect there is nothing to stop */
const canStop = computed(() => canManage.value && mode.value === "Protect");

const subtitle = computed(() => (status.value ? t("SECURITY_POSTURE.GUARD.SUBTITLE", { mode: modeName(mode.value) }) : ""));

const pendingLine = (r: GuardRequest) =>
  t("SECURITY_POSTURE.GUARD.PENDING_LINE", { number: r.number, summary: requestSummary(r), user: r.requestedBy, when: relative(r.createdDate) });

async function load() {
  loading.value = true;
  loadError.value = undefined;
  try {
    const [s, requests] = await Promise.all([api.guardStatus(), api.guardRequests({ states: ["Pending"], take: 100 }).catch(() => undefined)]);
    status.value = s;
    pending.value = requests?.results;
  } catch (error) {
    loadError.value = (error as Error).message;
  } finally {
    loading.value = false;
  }
}

function openApprovals() {
  openBlade({ name: "SecurityPostureApprovals", isWorkspace: true });
}

// ---- Mode --------------------------------------------------------------------------------------------------------

/** the card a person picked; nothing changes until they confirm in the dialog */
const selected = ref<GuardMode>();
const dialogOpen = ref(false);
const shown = computed(() => (dialogOpen.value && selected.value) || mode.value);
const modeOutcome = ref<{ tone: "success" | "info" | "danger"; text: string }>();

function select(m: GuardMode | undefined) {
  modeOutcome.value = undefined;
  if (!m || m === mode.value || !canManage.value) {
    dialogOpen.value = false;
    return;
  }
  selected.value = m;
  dialogOpen.value = true;
}

/** the dialog switched the mode, or sent leaving Protect for approval */
function modeDone(result: GuardStatus) {
  const target = selected.value;
  status.value = result;
  if (target && guardModeOf(result.mode) === target) {
    modeOutcome.value = { tone: "success", text: t("SECURITY_POSTURE.GUARD.MODE_CHANGED", { mode: modeName(target) }) };
  } else if (result.pendingModeRequest) {
    modeOutcome.value = { tone: "info", text: t("SECURITY_POSTURE.GUARD.SENT_FOR_APPROVAL", { number: result.pendingModeRequest.number }) };
  }
}

// ---- Temporary operators --------------------------------------------------------------------------------------------

const openAccess = () => openBlade({ name: "SecurityPostureGuardAccess" });

async function revoke(access: GuardAccess) {
  if (!(await showConfirmation(t("SECURITY_POSTURE.GUARD.REVOKE_CONFIRM", { users: access.users.join(", "), number: access.number })))) return;
  busy.value = access.id;
  try {
    await api.revokeGuardAccess(access.id);
    notification.success(t("SECURITY_POSTURE.GUARD.REVOKED", { number: access.number }));
    await load();
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    busy.value = undefined;
  }
}

async function emergencyStop() {
  if (!(await showConfirmation(t("SECURITY_POSTURE.GUARD.EMERGENCY_STOP_CONFIRM")))) return;
  busy.value = "stop";
  try {
    const result = await api.guardEmergencyStop();
    const minutes = result.accessTokensEndInMinutes ?? 0;
    const sessions = minutes > 0 ? t("SECURITY_POSTURE.GUARD.EMERGENCY_STOP_TOKENS", { minutes }) : t("SECURITY_POSTURE.GUARD.EMERGENCY_STOP_TOKENS_NOW");
    notification.success(
      `${t("SECURITY_POSTURE.GUARD.EMERGENCY_STOP_DONE", { access: result.accessRevoked, requests: result.requestsRejected, users: result.signedOut })} ${sessions}`,
    );
    await load();
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    busy.value = undefined;
  }
}

// ---- Trusted integrations: a platform setting (Settings › Security Posture › Guard) ---------------------------------

const TRUSTED_SETTING = "SecurityPosture.Guard.TrustedClients";
const canOpenSettings = computed(() => hasAccess("platform:setting:access"));

/** the Admin Shell's Settings workspace, scrolled to the setting */
async function openSettings() {
  try {
    await openBlade({ name: "PlatformSettings", isWorkspace: true, query: { setting: TRUSTED_SETTING } });
  } catch {
    notification(t("SECURITY_POSTURE.GUARD.TRUSTED_WHERE"));
  }
}

// ---- What Security Guard watches -------------------------------------------------------------------------------------

/** rules that need access in Protect first, then those only recorded; each by title */
const sortedRules = computed(() =>
  [...(status.value?.rules ?? [])].sort((a, b) => Number(ruleNeedsAccess(b)) - Number(ruleNeedsAccess(a)) || (a.title ?? "").localeCompare(b.title ?? "")),
);
const accessRules = computed(() => sortedRules.value.filter((r) => ruleNeedsAccess(r)));
/** collapsed: only the rules that need access (all of them when none does) */
const showAllRules = ref(false);
const shownRules = computed(() => (showAllRules.value || !accessRules.value.length ? sortedRules.value : accessRules.value));
const rulesHidden = computed(() => shownRules.value.length < sortedRules.value.length);

// ---- What needs a person -----------------------------------------------------------------------------------------

interface Step {
  id: string;
  tone: "danger" | "warn" | "ok" | "info";
  icon: string;
  title: string;
  text: string;
  action?: { label: string; run: () => void };
  /** for an item that only informs: a quiet link instead of a button */
  link?: { label: string; run: () => void };
}

const steps = computed<Step[]>(() => {
  const s = status.value;
  if (!s) return [];
  const list: Step[] = [];
  const emergency = s.activeAccess.filter((a) => a.emergency);
  if (emergency.length) {
    list.push({
      id: "emergency",
      tone: "danger",
      icon: "lucide-siren",
      title: t("SECURITY_POSTURE.GUARD.STEP_EMERGENCY_TITLE", { users: emergency.flatMap((a) => a.users).join(", ") }),
      text: t("SECURITY_POSTURE.GUARD.STEP_EMERGENCY_TEXT"),
    });
  }
  // only requests of other people can be decided here; without the list, the count of all pending requests stands in
  const forMe = pending.value ? pending.value.filter((r) => !sameUser(r.requestedBy, me.value)).length : s.pendingRequests;
  if (forMe && canApprove.value) {
    list.push({
      id: "waiting",
      tone: "warn",
      icon: "lucide-hourglass",
      title: t("SECURITY_POSTURE.GUARD.STEP_WAITING_TITLE", { count: forMe }),
      text: t("SECURITY_POSTURE.GUARD.STEP_WAITING_TEXT"),
      action: { label: t("SECURITY_POSTURE.GUARD.OPEN_APPROVALS"), run: openApprovals },
    });
  }
  // permanent operators are set in the server configuration: the step only explains and shows where they are
  if (!s.operators.length) {
    list.push({
      id: "operators",
      tone: mode.value === "Protect" ? "danger" : "warn",
      icon: "lucide-user-cog",
      title: t("SECURITY_POSTURE.GUARD.STEP_OPERATORS_TITLE"),
      text: t("SECURITY_POSTURE.GUARD.STEP_OPERATORS_TEXT"),
      link: { label: t("SECURITY_POSTURE.GUARD.STEP_OPERATORS_ACTION"), run: showOperators },
    });
  }
  // turning Protect on is the Mode section's job (its Recommended card); the list holds only what needs a person now
  const blocked = s.lastWeek.Block ?? 0;
  if (blocked) {
    list.push({
      id: "blocked",
      tone: "danger",
      icon: "lucide-ban",
      title: t("SECURITY_POSTURE.GUARD.STEP_BLOCKED_TITLE", { count: blocked }),
      text: t("SECURITY_POSTURE.GUARD.STEP_BLOCKED_TEXT"),
      action: { label: t("SECURITY_POSTURE.GUARD.STEP_BLOCKED_ACTION"), run: () => openEvents("Block") },
    });
  }
  // what this person asked for waits for someone else: shown for information, last
  const mine = pending.value?.filter((r) => sameUser(r.requestedBy, me.value)).length ?? 0;
  if (mine) {
    list.push({
      id: "mine",
      tone: "info",
      icon: "lucide-send",
      title: t("SECURITY_POSTURE.GUARD.STEP_MINE_TITLE", { count: mine }),
      text: t("SECURITY_POSTURE.GUARD.STEP_MINE_TEXT"),
      link: { label: t("SECURITY_POSTURE.GUARD.OPEN_APPROVALS"), run: openApprovals },
    });
  }
  return list;
});

// ---- What Protect would have stopped ---------------------------------------------------------------------------------

/** outside Protect, when last week's changes show people Protect would block */
/** appsettings.json for permanent operators: the same in every language */
const PERMANENT_EXAMPLE = `"SecurityPosture": {\n  "Guard": {\n    "Operators": ["admin"]\n  }\n}`;


function showOperators() {
  operatorsPanel.value?.scrollIntoView({ behavior: "smooth", block: "start" });
}

const stats = computed(() => [
  { action: "Block" as GuardAction, tone: "danger", value: status.value?.lastWeek.Block ?? 0, label: t("SECURITY_POSTURE.WIDGET.GUARD_BLOCKED") },
  { action: "Notify" as GuardAction, tone: "info", value: status.value?.lastWeek.Notify ?? 0, label: t("SECURITY_POSTURE.WIDGET.GUARD_RECORDED") },
]);

// ---- Blades ------------------------------------------------------------------------------------------------------

const openEvents = (action?: GuardAction) => openBlade({ name: "SecurityPostureGuardEvents", options: { action } });

const weekCount = computed(() => {
  const w = status.value?.lastWeek;
  return w ? (w.Block ?? 0) + (w.Notify ?? 0) : 0;
});

// Titles are translation keys: the widget bar translates them.
useBladeWidgets([
  {
    id: "SecurityPostureGuardEventsWidget",
    icon: "lucide-scroll-text",
    title: "SECURITY_POSTURE.GUARD.EVENTS_WIDGET",
    badge: weekCount,
    loading,
    onClick: () => openEvents(),
    onRefresh: load,
  },
]);

// an event's details opened by a link sit right under this screen: "All events of leo.park" opens the log on that person
exposeToChildren({ reload: load, filterByActor: (actor: string) => openBlade({ name: "SecurityPostureGuardEvents", options: { keyword: actor } }) });

const toolbar = computed<IBladeToolbar[]>(() => []);

onMounted(load);

useRefreshOnReturn(load);
</script>

<style lang="scss">
@use "../styles/shared";

// ---- Guard screen: the mode, the last week, what needs a person, the operators, what it watches ----

// three mode cards in a row; one under the other on a phone
.sp-guard-modes {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 8px;

  @container (max-width: 520px) {
    grid-template-columns: minmax(0, 1fr);
  }
}

// two classes: the Admin Shell's `[dir] button` reset outranks a single class
.sp-guard-modes .sp-guard-mode {
  position: relative;
  display: flex;
  flex-direction: column;
  align-items: stretch;
  gap: 4px;
  padding: 10px 12px;
  border: 1px solid var(--border-default, #ebebeb);
  border-radius: 12px;
  background: var(--bg-subtle, #fafafa);
  color: var(--fg-1, #404040);
  font: inherit;
  text-align: start;
  cursor: pointer;
  min-height: 44px;

  &:hover:not(:disabled) {
    border-color: var(--border-strong, #d4d4d4);
  }

  &:focus-visible {
    outline: 2px solid var(--color-primary-500, #319ed4);
    outline-offset: 2px;
  }

  &:disabled {
    cursor: default;
  }
}

.sp-guard-mode {
  &__head {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  &__name {
    flex: 1;
    min-width: 0;
    font-weight: 700;
    font-size: 14px;
    color: var(--fg-strong, #171717);
    overflow-wrap: anywhere;
  }

  &__text {
    font-size: 12px;
    line-height: 1.4;
    color: var(--fg-2, #737373);
  }

  &__tags {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
    margin-top: auto;

    &:empty {
      display: none;
    }
  }

  &__tag {
    padding: 1px 8px;
    border-radius: 999px;
    font-size: 12px;
    white-space: nowrap;
    font-weight: 700;
    background: var(--color-primary-500, #319ed4);
    color: var(--fg-on-primary, #fff);

    &--muted {
      font-weight: 600;
      background: var(--color-success-50, #ecf6f0);
      color: var(--color-success-700, #265b3b);
    }

    &--pending {
      background: var(--color-warning-100, #fdf0dc);
      color: var(--color-warning-700, #b5751a);
    }
  }
}

/* the mode picked to switch to: a dashed ring, so it reads apart from the solid "current" ring */
.sp-guard-modes .sp-guard-mode--chosen {
  background: var(--color-primary-50, #eef7fc);
  border-color: var(--color-primary-500, #319ed4);
  border-style: dashed;
  box-shadow: 0 0 0 1px var(--color-primary-200, #b6dcf0);
}

.sp-guard-modes .sp-guard-mode--current {
  border-style: solid;
  border-color: var(--color-primary-500, #319ed4);
  box-shadow: 0 0 0 1px var(--color-primary-500, #319ed4);
  background: var(--bg-surface, #fff);
}

// Off in force: grey, nothing is checked
.sp-guard-modes .sp-guard-mode--Off.sp-guard-mode--current {
  border-color: var(--neutrals-400, #9ca3af);
  box-shadow: 0 0 0 1px var(--neutrals-400, #9ca3af);

  .sp-guard-mode__tag:first-child {
    background: var(--neutrals-500, #6b7280);
  }
}

// "goes to a second person" (the access blade) and the line of a request waiting for approval
.sp-gp {
  &__second {
    display: flex;
    align-items: center;
    gap: 8px;
    margin: 0;
    font-size: 13px;
    font-weight: 600;
    color: var(--color-warning-700, #b5751a);
  }

  &__pending {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 4px 8px;
    padding: 8px 10px;
    border-radius: 8px;
    background: var(--color-warning-50, #fef7ec);
    color: var(--fg-1, #404040);
    font-size: 13px;

    > span {
      flex: 1 1 220px;
      min-width: 0;
      overflow-wrap: anywhere;
    }
  }
}

// temporary operators: one row per grant, Revoke at the end
.sp-guard-access {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin: 0;
  padding: 0;
  list-style: none;

  &__item {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px 12px;
    padding: 10px 12px;
    border: 1px solid var(--neutrals-200, #e5e7eb);
    border-radius: 10px;
    background: var(--bg-surface, #fff);

    &--emergency {
      border-color: var(--color-danger-200, #f9c4c4);
      background: var(--color-danger-50, #fff1f1);
    }
  }

  &__main {
    flex: 1 1 240px;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
    font-size: 13px;
    line-height: 1.45;
    overflow-wrap: anywhere;
  }

  &__who {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 4px 8px;

    b {
      font-size: 14px;
    }
  }

  &__revoke {
    flex: none;
  }
}

.sp-guard-operators {
  scroll-margin-top: 8px;
}

// "Permanent operators" and "Temporary operators" inside the Operators panel
.sp-guard-group {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
  padding-top: 10px;
  border-top: 1px solid var(--border-default, #ebebeb);

  &__title {
    display: flex;
    align-items: center;
    gap: 6px;
    margin: 0;
    font-size: 13px;
    font-weight: 700;
    color: var(--fg-strong, #171717);
  }
}

// "Trusted integrations: 2 (erp, store-app) · Change in Settings"
.sp-guard-trusted {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  margin: 0;
  padding-top: 10px;
  border-top: 1px solid var(--border-default, #ebebeb);
  font-size: 13px;
  color: var(--fg-1, #404040);

  &__text {
    flex: 1;
    min-width: 0;
    overflow-wrap: anywhere;
  }

  &__names {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 12px;
    color: var(--fg-2, #737373);
  }
}

// what Security Guard watches: a rule's title and what it does in Protect
.sp-gwatch {
  display: flex;
  flex-direction: column;
  margin: 0;
  padding: 0;
  list-style: none;

  &__item {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 4px 12px;
    padding: 7px 0;
    border-bottom: 1px solid var(--neutrals-100, #f3f4f6);
    font-size: 13px;

    &:last-child {
      border-bottom: 0;
    }
  }

  &__title {
    flex: 1 1 220px;
    min-width: 0;
    color: var(--fg-1, #404040);
    overflow-wrap: anywhere;
  }
}

// [dir] outranks the shell's `[dir] .sp-link`
[dir] .sp-panel .sp-gwatch__toggle {
  align-self: flex-start;
}

.sp-gsteps {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin: 0;
  padding: 0;
  list-style: none;

  &__item {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px 12px;
    padding: 10px 12px;
    border: 1px solid var(--neutrals-200, #e5e7eb);
    border-radius: 10px;
    background: var(--bg-surface, #fff);

    &--warn {
      border-color: var(--color-warning-200, #f6dca8);
      background: var(--color-warning-50, #fdf6e7);

      .sp-gsteps__icon {
        color: var(--color-warning-600, #c27c0e);
      }
    }

    &--danger {
      border-color: var(--color-danger-200, #f9c4c4);
      background: var(--color-danger-50, #fff1f1);

      .sp-gsteps__icon {
        color: var(--color-danger-600, #ed2020);
      }
    }

    &--ok .sp-gsteps__icon {
      color: var(--color-success-600, #357a50);
    }

    // for information only (your own requests waiting for someone else)
    &--info {
      background: var(--bg-subtle, #fafafa);

      .sp-gsteps__icon {
        color: var(--fg-2, #737373);
      }
    }
  }

  &__icon {
    flex: none;
  }

  // the text keeps at least 220px; when the row can't fit the button too, the button wraps under the text
  &__text {
    flex: 1 1 220px;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
    font-size: 13px;
    line-height: 1.45;

    b {
      font-size: 14px;
    }

    span {
      color: var(--neutrals-700, #374151);
    }
  }

  &__action {
    flex: none;
  }
}

// a quiet link under an informing item's text; [dir] outranks the shell's `[dir] .sp-link`
[dir] .sp-gsteps .sp-gsteps__link {
  align-self: flex-start;
  margin-top: 2px;
}

// four tiles in a row; two by two in a narrow blade or on a phone
.sp-kpis.sp-guard-kpis {
  grid-template-columns: repeat(4, minmax(0, 1fr));
  margin-top: 0;

  @container (max-width: 560px) {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

.sp-kpis.sp-guard-kpis.sp-guard-kpis--2 {
  grid-template-columns: repeat(2, minmax(0, 1fr));
}

.sp-guard-how {
  font-size: 13px;

  summary {
    width: fit-content;
    color: var(--primary-600, #2a8bc0);
    cursor: pointer;
  }

  &[open] summary {
    margin-bottom: 6px;
  }

  .sp-note {
    margin: 0 0 6px;
  }
}

.sp-guard-how__code {
  margin: 0;
  padding: 8px 10px;
  border-radius: 6px;
  background: var(--neutrals-50, #fafafa);
  border: 1px solid var(--neutrals-200, #e5e7eb);
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
  line-height: 1.5;
  white-space: pre;
  overflow-x: auto;
}

.sp-guard-names {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.sp-guard-name {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 8px;
  border-radius: 6px;
  border: 1px solid var(--border-default, #ebebeb);
  background: var(--bg-subtle, #fafafa);
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 12px;
  overflow-wrap: anywhere;
}

.sp-guard-missing {
  margin: 0;
  font-size: 13px;
  color: var(--color-danger-600, #ed2020);
  font-weight: 600;
}

.sp-guard-events-panel {
  scroll-margin-top: 8px;
}

.sp-guard-events {
  &__badge,
  &__what {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 2px;
    min-width: 0;
    overflow-wrap: anywhere;
  }

  th:first-child {
    width: 1%;
    white-space: nowrap;
  }

  // names, addresses and times are short: keep them whole instead of breaking them inside a narrow column
  &__who,
  &__when {
    white-space: nowrap;

    .sp-guard-events__what {
      overflow-wrap: normal;
    }
  }

  // A narrow blade (beside the Guard screen): one compact row per event instead of a card of labelled values.
  //   rule and change .................... when
  //   [result] who · client · address
  @container (max-width: 520px) {
    &.sp-table--stack tr {
      grid-template-columns: auto minmax(0, 1fr) auto;
      grid-template-areas:
        "what what when"
        "badge who who";
      column-gap: 8px;
      row-gap: 4px;
      align-items: center;
      padding: 8px 0;
    }

    &.sp-table--stack td {
      display: block;

      &::before {
        content: none;
      }

      &:nth-child(1) {
        grid-area: badge;

        .sp-guard-events__badge {
          flex-direction: row;
          flex-wrap: wrap;
          align-items: center;
          gap: 2px 6px;
        }
      }

      &:nth-child(2) {
        grid-area: what;
      }

      &:nth-child(3) {
        grid-area: who;
      }

      &:nth-child(4) {
        grid-area: when;
        font-size: 12px;
        color: var(--fg-2, #737373);
      }
    }

    // the third line (operation · rule id · mode) repeats the first two; the full table shows it
    .sp-guard-events__what > .sp-note {
      display: none;
    }

    .sp-guard-events__who .sp-guard-events__what {
      flex-direction: row;
      flex-wrap: wrap;
      gap: 0 6px;
      font-size: 12px;
      color: var(--fg-2, #737373);
    }
  }
}

// what became of the request behind an event: "→ Approved by tomas.berg"
.sp-guard-outcome {
  font-size: 12px;
  font-weight: 600;
  white-space: nowrap;

  &--success {
    color: var(--color-success-700, #265b3b);
  }

  &--danger {
    color: var(--color-danger-700, #b71414);
  }

  &--warning {
    color: var(--color-warning-700, #b5751a);
  }

  &--info {
    color: var(--fg-2, #737373);
  }
}
</style>
