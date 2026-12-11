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

        <!-- 1. The mode: three cards, the one in force marked; picking another asks to confirm under them -->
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
              :class="[`sp-guard-mode--${m}`, { 'sp-guard-mode--current': m === mode, 'sp-guard-mode--chosen': m === selected && m !== mode }]"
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

          <!-- Switching: at once when raising, through a second person when leaving Protect -->
          <div
            v-if="canManage && selected && selected !== mode"
            class="sp-gp"
            aria-live="polite"
          >
            <VcBanner
              v-if="selected === 'Protect' && !status.operators.length"
              variant="warning"
              icon="lucide-triangle-alert"
            >
              {{ t("SECURITY_POSTURE.GUARD.PROTECT_NO_OPERATORS") }}
            </VcBanner>
            <template v-if="leavingProtect">
              <p class="sp-gp__second">
                <VcIcon
                  icon="lucide-users"
                  size="s"
                />
                {{ t("SECURITY_POSTURE.GUARD.SECOND_PERSON") }}
              </p>
              <VcInput
                v-model="comment"
                :label="t('SECURITY_POSTURE.GUARD.COMMENT')"
                :placeholder="t('SECURITY_POSTURE.GUARD.LEAVE_COMMENT_PLACEHOLDER')"
              />
            </template>
            <p
              v-else
              class="sp-note"
            >
              {{ t("SECURITY_POSTURE.GUARD.APPLIES_AT_ONCE") }}
            </p>
            <div class="sp-actions">
              <VcButton
                :icon="leavingProtect ? 'lucide-send' : MODE_ICONS[selected]"
                :loading="busy === 'mode'"
                :disabled="!!busy"
                @click="applyMode(selected)"
                >{{ leavingProtect ? t("SECURITY_POSTURE.GUARD.ASK_SWITCH_TO", { mode: modeName(selected) }) : t("SECURITY_POSTURE.GUARD.SWITCH_TO", { mode: modeName(selected) }) }}</VcButton
              >
              <VcButton
                variant="ghost"
                :disabled="!!busy"
                @click="select(undefined)"
                >{{ t("SECURITY_POSTURE.GUARD.CANCEL") }}</VcButton
              >
            </div>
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

        <!-- 2. Who has access now, with the way to give it and the emergency stop -->
        <section
          v-if="status"
          class="sp-panel"
          data-tour="guard-access"
        >
          <header class="sp-panel__header">
            <h3>{{ t("SECURITY_POSTURE.GUARD.ACCESS_TITLE") }}</h3>
          </header>
          <p class="sp-note">{{ t("SECURITY_POSTURE.GUARD.ACCESS_NOTE") }}</p>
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
                <span>{{ groupsLabel(a.groups) }}</span>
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
          <p
            v-else
            class="sp-empty"
          >
            {{ mode === "Protect" ? t("SECURITY_POSTURE.GUARD.ACCESS_NONE_PROTECT") : t("SECURITY_POSTURE.GUARD.ACCESS_NONE") }}
          </p>
          <div
            v-if="canAskAccess || canManage"
            class="sp-actions"
          >
            <VcButton
              v-if="canAskAccess"
              icon="lucide-key-round"
              @click="openAccess"
              >{{ canGive ? t("SECURITY_POSTURE.GUARD.GIVE_ACCESS") : t("SECURITY_POSTURE.GUARD.ASK_ACCESS") }}</VcButton
            >
            <VcButton
              v-if="canManage"
              variant="danger"
              icon="lucide-octagon-alert"
              :loading="busy === 'stop'"
              :disabled="!!busy"
              @click="emergencyStop"
              >{{ t("SECURITY_POSTURE.GUARD.EMERGENCY_STOP") }}</VcButton
            >
          </div>
          <p
            v-if="canManage"
            class="sp-note"
          >
            {{ t("SECURITY_POSTURE.GUARD.EMERGENCY_STOP_NOTE") }}
          </p>
        </section>

        <!-- 3. Operators (who may get access) and trusted integrations -->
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
          <div class="sp-gl">
            <div
              v-for="l in lists"
              :key="l.id"
              class="sp-gl__list"
            >
              <h5>{{ l.title }}</h5>
              <div class="sp-guard-names">
                <span
                  v-for="name in l.values"
                  :key="name"
                  class="sp-guard-name"
                >
                  {{ name }}
                  <button
                    v-if="canManage"
                    type="button"
                    class="sp-guard-name__remove"
                    :disabled="!!busy"
                    :aria-label="t('SECURITY_POSTURE.GUARD.REMOVE_ITEM', { name })"
                    :title="t('SECURITY_POSTURE.GUARD.REMOVE_ITEM', { name })"
                    @click="removeFrom(l.id, name)"
                  >
                    ×
                  </button>
                </span>
                <span
                  v-if="!l.values.length"
                  :class="l.id === 'operators' && mode === 'Protect' ? 'sp-guard-missing' : 'sp-note'"
                  >{{ t("SECURITY_POSTURE.GUARD.NONE") }}</span
                >
              </div>
              <div
                v-if="l.id === 'operators' && pendingOperators"
                class="sp-gp__pending"
              >
                <VcIcon
                  icon="lucide-hourglass"
                  size="s"
                />
                <span>{{ pendingLine(pendingOperators) }}</span>
                <button
                  type="button"
                  class="sp-link"
                  @click="openApprovals"
                >
                  {{ t("SECURITY_POSTURE.GUARD.OPEN_APPROVALS") }}
                </button>
              </div>
              <div
                v-if="canManage"
                class="sp-gl__add"
              >
                <VcInput
                  v-model="adding[l.id]"
                  :placeholder="l.placeholder"
                  :aria-label="l.addLabel"
                  :disabled="!!busy"
                  @keydown.enter.prevent="addTo(l.id)"
                />
                <VcButton
                  variant="outline"
                  icon="lucide-plus"
                  :loading="busy === l.id"
                  :disabled="!!busy || !String(adding[l.id] ?? '').trim()"
                  @click="addTo(l.id)"
                  >{{ t("SECURITY_POSTURE.GUARD.ADD") }}</VcButton
                >
              </div>
              <p
                v-if="listOutcome[l.id]"
                class="sp-gl__result"
                :class="`sp-gl__result--${listOutcome[l.id]!.tone}`"
                role="status"
              >
                {{ listOutcome[l.id]!.text }}
                <button
                  v-if="listOutcome[l.id]!.approvals"
                  type="button"
                  class="sp-link"
                  @click="openApprovals"
                >
                  {{ t("SECURITY_POSTURE.GUARD.OPEN_APPROVALS") }}
                </button>
              </p>
            </div>
          </div>
        </section>

        <!-- 4. What needs a person now, most urgent first, each with the step that settles it -->
        <section
          v-if="status"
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

        <!-- 5. The last week in three counts; each opens the events with that outcome -->
        <section
          v-if="status"
          class="sp-panel"
          data-tour="guard-events"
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
            class="sp-kpis sp-guard-kpis sp-guard-kpis--3"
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
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
// Security Guard: the mode, who has access now, the operators, what needs a person and the last week. Giving access,
// the events and the rules each open in their own blade.
import { notification, useBlade, useBladeWidgets, usePermissions, usePopup, useUser, type IBladeToolbar } from "@vc-shell/framework";
import { VcBanner, VcBlade, VcButton, VcContainer, VcIcon, VcInput } from "@vc-shell/framework/ui";
import { computed, onMounted, reactive, ref } from "vue";
import { api, GUARD_MODES, guardModeOf, type GuardAccess, type GuardAction, type GuardMode, type GuardRequest, type GuardStatus } from "../api";
import { formatDateTime, relative } from "../format";
import { groupsLabel, MODE_ICONS, modeName, modeText, requestSummary, sameUser } from "../guard-format";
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

const canManage = computed(() => hasAccess("security-posture:manage"));
/** a security officer gives access to other people at once */
const canGive = computed(() => canManage.value || hasAccess("security-posture:approve"));
const me = computed(() => user.value?.userName);
const isOperator = computed(() => !!status.value?.operators.some((o) => sameUser(o, me.value)));
/** an operator may ask for access for themself; an officer gives it to operators */
const canAskAccess = computed(() => !!status.value?.operators.length && (canGive.value || isOperator.value));
const mode = computed<GuardMode>(() => guardModeOf(status.value?.mode));
const pendingMode = computed(() => status.value?.pendingModeRequest ?? undefined);
const requestedMode = computed(() => (pendingMode.value ? guardModeOf(pendingMode.value.mode) : undefined));
const pendingOperators = computed(() => status.value?.pendingOperatorRequest ?? undefined);

const subtitle = computed(() => (status.value ? t("SECURITY_POSTURE.GUARD.SUBTITLE", { mode: modeName(mode.value) }) : ""));

const pendingLine = (r: GuardRequest) =>
  t("SECURITY_POSTURE.GUARD.PENDING_LINE", { number: r.number, summary: requestSummary(r), user: r.requestedBy, when: relative(r.createdDate) });

async function load() {
  loading.value = true;
  loadError.value = undefined;
  try {
    status.value = await api.guardStatus();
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

/** the card a person picked; nothing changes until they confirm under the cards */
const selected = ref<GuardMode>();
const shown = computed(() => selected.value ?? mode.value);
const comment = ref<string | number | Date | null | undefined>("");
const modeOutcome = ref<{ tone: "success" | "info" | "danger"; text: string }>();
/** leaving Protect waits for another person; raising applies at once */
const leavingProtect = computed(() => mode.value === "Protect" && !!selected.value && selected.value !== "Protect");

function select(m: GuardMode | undefined) {
  if (selected.value !== m) {
    modeOutcome.value = undefined;
    comment.value = "";
  }
  selected.value = m === mode.value ? undefined : m;
}

async function applyMode(target: GuardMode) {
  busy.value = "mode";
  modeOutcome.value = undefined;
  try {
    const text = String(comment.value ?? "").trim();
    const result = await api.setGuardMode({ mode: target, comment: text || undefined });
    status.value = result;
    selected.value = undefined;
    comment.value = "";
    if (guardModeOf(result.mode) === target) {
      modeOutcome.value = { tone: "success", text: t("SECURITY_POSTURE.GUARD.MODE_CHANGED", { mode: modeName(target) }) };
    } else if (result.pendingModeRequest) {
      modeOutcome.value = { tone: "info", text: t("SECURITY_POSTURE.GUARD.SENT_FOR_APPROVAL", { number: result.pendingModeRequest.number }) };
    }
  } catch (error) {
    modeOutcome.value = { tone: "danger", text: (error as Error).message };
  } finally {
    busy.value = undefined;
  }
}

// ---- Access ------------------------------------------------------------------------------------------------------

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
    notification.success(
      t("SECURITY_POSTURE.GUARD.EMERGENCY_STOP_DONE", { access: result.accessRevoked, requests: result.requestsRejected, users: result.signedOut }),
    );
    await load();
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    busy.value = undefined;
  }
}

// ---- Operators (Guard API) and trusted clients (a platform setting) ----------------------------------------------

type ListId = "operators" | "trusted";
const TRUSTED_SETTING = "SecurityPosture.Guard.TrustedClients";
const adding = reactive<Record<ListId, string | number | Date | null | undefined>>({ operators: "", trusted: "" });
const listOutcome = reactive<Partial<Record<ListId, { tone: "success" | "info" | "danger"; text: string; approvals?: boolean }>>>({});

const listValues = (id: ListId) => (id === "operators" ? status.value?.operators : status.value?.trustedClients) ?? [];
const lists = computed(() => [
  {
    id: "operators" as const,
    title: t("SECURITY_POSTURE.GUARD.OPERATORS"),
    values: listValues("operators"),
    placeholder: t("SECURITY_POSTURE.GUARD.ADD_OPERATOR_PLACEHOLDER"),
    addLabel: t("SECURITY_POSTURE.GUARD.ADD_OPERATOR"),
  },
  {
    id: "trusted" as const,
    title: t("SECURITY_POSTURE.GUARD.TRUSTED_CLIENTS"),
    values: listValues("trusted"),
    placeholder: t("SECURITY_POSTURE.GUARD.ADD_TRUSTED_PLACEHOLDER"),
    addLabel: t("SECURITY_POSTURE.GUARD.ADD_TRUSTED"),
  },
]);

async function changeOperators(add: string[], remove: string[]): Promise<boolean> {
  busy.value = "operators";
  listOutcome.operators = undefined;
  const before = pendingOperators.value?.id;
  try {
    const result = await api.setGuardOperators({ add, remove });
    status.value = result;
    const request = result.pendingOperatorRequest;
    if (add.length && !add.every((name) => result.operators.some((o) => sameUser(o, name))) && request && request.id !== before) {
      listOutcome.operators = { tone: "info", text: t("SECURITY_POSTURE.GUARD.SENT_FOR_APPROVAL", { number: request.number }), approvals: true };
    } else {
      listOutcome.operators = { tone: "success", text: t("SECURITY_POSTURE.GUARD.LIST_SAVED") };
    }
    return true;
  } catch (error) {
    listOutcome.operators = { tone: "danger", text: t("SECURITY_POSTURE.GUARD.LIST_FAILED", { error: (error as Error).message }) };
    return false;
  } finally {
    busy.value = undefined;
  }
}

async function saveTrusted(values: string[]): Promise<boolean> {
  busy.value = "trusted";
  listOutcome.trusted = undefined;
  try {
    const result = await api.saveSettings([{ name: TRUSTED_SETTING, value: values.join(",") }]);
    if (result.ok) {
      listOutcome.trusted = { tone: "success", text: t("SECURITY_POSTURE.GUARD.LIST_SAVED") };
    } else if (result.requestNumber) {
      listOutcome.trusted = { tone: "info", text: t("SECURITY_POSTURE.GUARD.SENT_FOR_APPROVAL", { number: result.requestNumber }), approvals: true };
    } else {
      listOutcome.trusted = { tone: "danger", text: t("SECURITY_POSTURE.GUARD.LIST_FAILED", { error: result.message ?? "" }) };
      return false;
    }
    await load();
    return true;
  } finally {
    busy.value = undefined;
  }
}

async function addTo(id: ListId) {
  const value = String(adding[id] ?? "").trim();
  if (!value || busy.value) return;
  const current = listValues(id);
  if (current.some((x) => sameUser(x, value))) {
    adding[id] = "";
    listOutcome[id] = { tone: "info", text: t("SECURITY_POSTURE.GUARD.LIST_ALREADY", { name: value }) };
    return;
  }
  const saved = id === "operators" ? await changeOperators([value], []) : await saveTrusted([...current, value]);
  if (saved) adding[id] = "";
}

async function removeFrom(id: ListId, name: string) {
  if (busy.value) return;
  if (id === "operators") {
    if (!(await showConfirmation(t("SECURITY_POSTURE.GUARD.REMOVE_OPERATOR_CONFIRM", { name })))) return;
    await changeOperators([], [name]);
  } else {
    await saveTrusted(listValues(id).filter((x) => x !== name));
  }
}

// ---- What needs a person -----------------------------------------------------------------------------------------

interface Step {
  id: string;
  tone: "danger" | "warn" | "ok";
  icon: string;
  title: string;
  text: string;
  action?: { label: string; run: () => void };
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
  if (s.pendingRequests) {
    list.push({
      id: "waiting",
      tone: "warn",
      icon: "lucide-hourglass",
      title: t("SECURITY_POSTURE.GUARD.STEP_WAITING_TITLE", { count: s.pendingRequests }),
      text: t("SECURITY_POSTURE.GUARD.STEP_WAITING_TEXT"),
      action: { label: t("SECURITY_POSTURE.GUARD.OPEN_APPROVALS"), run: openApprovals },
    });
  }
  if (!s.operators.length) {
    list.push({
      id: "operators",
      tone: mode.value === "Protect" ? "danger" : "warn",
      icon: "lucide-user-plus",
      title: t("SECURITY_POSTURE.GUARD.STEP_OPERATORS_TITLE"),
      text: t("SECURITY_POSTURE.GUARD.STEP_OPERATORS_TEXT"),
      action: canManage.value ? { label: t("SECURITY_POSTURE.GUARD.STEP_OPERATORS_ACTION"), run: showOperators } : undefined,
    });
  }
  if (mode.value !== "Protect") {
    list.push({
      id: "protect",
      tone: "warn",
      icon: mode.value === "Off" ? "lucide-power-off" : "lucide-eye",
      title: mode.value === "Off" ? t("SECURITY_POSTURE.GUARD.STEP_OFF_TITLE") : t("SECURITY_POSTURE.GUARD.STEP_OBSERVE_TITLE"),
      text: t("SECURITY_POSTURE.GUARD.STEP_PROTECT_TEXT"),
      action: canManage.value && !pendingMode.value ? { label: t("SECURITY_POSTURE.GUARD.STEP_PROTECT_ACTION"), run: () => select("Protect") } : undefined,
    });
  }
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
  if (!list.length) {
    list.push({ id: "quiet", tone: "ok", icon: "lucide-circle-check", title: t("SECURITY_POSTURE.GUARD.STEP_QUIET_TITLE"), text: t("SECURITY_POSTURE.GUARD.STEP_QUIET_TEXT") });
  }
  return list;
});

function showOperators() {
  operatorsPanel.value?.scrollIntoView({ behavior: "smooth", block: "start" });
  operatorsPanel.value?.querySelector("input")?.focus({ preventScroll: true });
}

const stats = computed(() => [
  { action: "Block" as GuardAction, tone: "danger", value: status.value?.lastWeek.Block ?? 0, label: t("SECURITY_POSTURE.WIDGET.GUARD_BLOCKED") },
  { action: "RequireApproval" as GuardAction, tone: "warn", value: status.value?.lastWeek.RequireApproval ?? 0, label: t("SECURITY_POSTURE.WIDGET.GUARD_APPROVAL") },
  { action: "Notify" as GuardAction, tone: "info", value: status.value?.lastWeek.Notify ?? 0, label: t("SECURITY_POSTURE.WIDGET.GUARD_RECORDED") },
]);

// ---- Blades ------------------------------------------------------------------------------------------------------

const openEvents = (action?: GuardAction) => openBlade({ name: "SecurityPostureGuardEvents", options: { action } });
const openRules = () => openBlade({ name: "SecurityPostureGuardRules" });

const weekCount = computed(() => {
  const w = status.value?.lastWeek;
  return w ? (w.Block ?? 0) + (w.RequireApproval ?? 0) + (w.Notify ?? 0) : 0;
});

// Titles are translation keys: the widget bar translates them. The tour finds the rules widget by its id
// (tour.ts maps the "guard-rules-widget" anchor to [data-widget-id]).
useBladeWidgets([
  {
    id: "SecurityPostureGuardRulesWidget",
    icon: "lucide-list-checks",
    title: "SECURITY_POSTURE.GUARD.RULES_WIDGET",
    badge: computed(() => status.value?.rules.length ?? 0),
    loading,
    onClick: openRules,
    onRefresh: load,
  },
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

exposeToChildren({ reload: load });

const toolbar = computed<IBladeToolbar[]>(() => []);

onMounted(load);

useRefreshOnReturn(load);
</script>

<style lang="scss">
@use "../styles/shared";

// ---- Guard screen: the mode, who has access, operators, what needs a person, the last week ----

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

// switching: what happens, a comment when it goes to a second person, the button
.sp-gp {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px 14px;
  border: 1px solid var(--border-default, #ebebeb);
  border-radius: 12px;
  background: var(--bg-surface, #fff);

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

// who has access now: one row per access, Revoke at the end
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

// four tiles in a row; two by two in a narrow blade or on a phone
.sp-kpis.sp-guard-kpis {
  grid-template-columns: repeat(4, minmax(0, 1fr));
  margin-top: 0;

  @container (max-width: 560px) {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

.sp-kpis.sp-guard-kpis.sp-guard-kpis--3 {
  grid-template-columns: repeat(3, minmax(0, 1fr));
}

// operators and trusted clients: two lists side by side, one under the other when narrow
.sp-gl {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
  gap: 12px 20px;

  @container (max-width: 600px) {
    grid-template-columns: minmax(0, 1fr);
  }

  h5 {
    margin: 0;
    font-size: 13px;
    font-weight: 700;
    color: var(--fg-strong, #171717);
  }

  &__list {
    display: flex;
    flex-direction: column;
    gap: 8px;
    min-width: 0;
  }

  &__add {
    display: flex;
    gap: 8px;
    align-items: flex-start;

    > :first-child {
      flex: 1;
      min-width: 0;
    }
  }

  &__result {
    margin: 0;
    font-size: 13px;
    overflow-wrap: anywhere;

    &--success {
      color: var(--color-success-700, #265b3b);
    }

    &--info {
      color: var(--color-warning-700, #b5751a);
      font-weight: 600;
    }

    &--danger {
      color: var(--color-danger-700, #b71414);
    }
  }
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
  padding: 1px 4px 1px 8px;
  border-radius: 6px;
  border: 1px solid var(--border-default, #ebebeb);
  background: var(--bg-subtle, #fafafa);
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 12px;
  overflow-wrap: anywhere;
}

[dir] .sp-guard-name .sp-guard-name__remove {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 24px;
  min-height: 24px;
  padding: 0;
  border: 0;
  border-radius: 4px;
  background: transparent;
  color: var(--fg-2, #737373);
  font: inherit;
  font-size: 16px;
  line-height: 1;
  cursor: pointer;

  &:hover:not(:disabled) {
    background: var(--color-danger-50, #fff1f1);
    color: var(--color-danger-700, #b71414);
  }

  &:focus-visible {
    outline: 2px solid var(--color-primary-500, #319ed4);
  }

  &:disabled {
    cursor: default;
    opacity: 0.5;
  }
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
