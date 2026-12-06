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

        <!-- Lockdown: red, with its end and the way out -->
        <section
          v-if="status && inLockdown"
          class="sp-guard-lockdown"
          role="alert"
          data-tour="guard-levels"
        >
          <VcIcon
            icon="lucide-siren"
            size="l"
          />
          <div class="sp-guard-lockdown__text">
            <b>{{ t("SECURITY_POSTURE.GUARD.LOCKDOWN_ACTIVE") }}</b>
            <span>{{
              status.lockdownUntil ? t("SECURITY_POSTURE.GUARD.LOCKDOWN_UNTIL", { date: formatDateTime(status.lockdownUntil) }) : t("SECURITY_POSTURE.GUARD.LOCKDOWN_NO_END")
            }}</span>
            <span>{{ t("SECURITY_POSTURE.GUARD.LOCKDOWN_EFFECT") }}</span>
          </div>
          <VcButton
            v-if="canManage && !pendingLevel"
            variant="danger"
            icon="lucide-lock-open"
            @click="openMode(1)"
            >{{ isBreakGlass ? t("SECURITY_POSTURE.GUARD.END_LOCKDOWN_NOW") : t("SECURITY_POSTURE.GUARD.REQUEST_END_LOCKDOWN") }}</VcButton
          >
        </section>

        <!-- The mode in force, in one sentence, and the one way to change it -->
        <section
          v-if="status && !inLockdown"
          class="sp-gh"
          :class="`sp-gh--${currentMode}`"
          data-tour="guard-levels"
        >
          <VcIcon
            class="sp-gh__icon"
            :icon="MODE_ICONS[currentMode]"
            size="xl"
          />
          <div class="sp-gh__text">
            <span class="sp-gh__label">{{ t("SECURITY_POSTURE.GUARD.MODE_IN_FORCE") }}</span>
            <h2 class="sp-gh__name">{{ modeName(currentMode) }}</h2>
            <p class="sp-gh__what">{{ modeText(currentMode) }}</p>
            <p
              v-if="pending"
              class="sp-gh__pending"
            >
              <VcIcon
                icon="lucide-hourglass"
                size="s"
              />
              {{ t("SECURITY_POSTURE.GUARD.PENDING_LINE", { number: pending.number, summary: pendingSummary(pending), user: pending.requestedBy, when: relative(pending.createdDate) }) }}
            </p>
          </div>
          <VcButton
            class="sp-gh__change"
            variant="outline"
            icon="lucide-sliders-horizontal"
            @click="openMode()"
            >{{ canManage ? t("SECURITY_POSTURE.GUARD.CHANGE_MODE") : t("SECURITY_POSTURE.GUARD.SEE_MODES") }}</VcButton
          >
        </section>

        <!-- What needs a person now, most urgent first, each with the step that settles it -->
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

        <!-- The last week in three counts; each opens the events with that outcome -->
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
// Security Guard: what is in force, what needs a person now and the last week. Changing the mode, who is let
// through, the events and the rules each open in their own blade.
import { useBlade, useBladeWidgets, usePermissions, useUser, type IBladeToolbar } from "@vc-shell/framework";
import { VcBanner, VcBlade, VcButton, VcContainer, VcIcon } from "@vc-shell/framework/ui";
import { computed, onMounted, ref } from "vue";
import { api, guardLevelIndex, type GuardAction, type GuardRequest, type GuardStatus } from "../api";
import { formatDateTime, relative } from "../format";
import { CUSTOM_MODE, levelName, MODE_ICONS, modeName, modeText, requestSummary, sameUser } from "../guard-format";
import { t } from "../i18n";
import { useRefreshOnReturn } from "../refresh-on-return";

defineBlade({ url: "/security-guard", name: "SecurityPostureGuard", isWorkspace: true, permissions: ["security-posture:read"] });

const { openBlade, exposeToChildren } = useBlade();
const { hasAccess } = usePermissions();
const { user } = useUser();

const status = ref<GuardStatus>();
const loading = ref(false);
const loadError = ref<string>();

const canManage = computed(() => hasAccess("security-posture:manage"));
const level = computed(() => guardLevelIndex(status.value?.level));
const inLockdown = computed(() => level.value === 3);
const customOn = computed(() => !!status.value?.customMode && !inLockdown.value);
/** what is in force: a level 0..3, or Custom (4) */
const currentMode = computed(() => (customOn.value ? CUSTOM_MODE : level.value));
const pendingLevel = computed(() => status.value?.pendingLevelRequest ?? undefined);
/** a change of the mode itself that waits for a second person */
const pending = computed(() => pendingLevel.value ?? status.value?.pendingCustomRequest ?? undefined);
const pendingSummary = (r: GuardRequest) => requestSummary(r, guardLevelIndex);
const isBreakGlass = computed(() => !!status.value?.breakGlassUsers.some((u) => sameUser(u, user.value?.userName)));

const subtitle = computed(() => {
  if (!status.value) return "";
  if (customOn.value) return t("SECURITY_POSTURE.GUARD.SUBTITLE_CUSTOM");
  return t("SECURITY_POSTURE.GUARD.SUBTITLE", { level: level.value, name: levelName(level.value) });
});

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

// ---- What needs a person ---------------------------------------------------------------------------------------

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
  if (!s.breakGlassUsers.length) {
    list.push({
      id: "break-glass",
      tone: "warn",
      icon: "lucide-key-round",
      title: t("SECURITY_POSTURE.GUARD.STEP_BREAK_GLASS_TITLE"),
      text: t("SECURITY_POSTURE.GUARD.STEP_BREAK_GLASS_TEXT"),
      action: { label: t("SECURITY_POSTURE.GUARD.STEP_BREAK_GLASS_ACTION"), run: openAccess },
    });
  }
  if (currentMode.value === 0) {
    list.push({
      id: "observe",
      tone: "warn",
      icon: "lucide-eye",
      title: t("SECURITY_POSTURE.GUARD.STEP_OBSERVE_TITLE"),
      text: t("SECURITY_POSTURE.GUARD.STEP_OBSERVE_TEXT"),
      action: canManage.value ? { label: t("SECURITY_POSTURE.GUARD.STEP_OBSERVE_ACTION"), run: () => openMode(1) } : undefined,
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

const stats = computed(() => [
  { action: "Block" as GuardAction, tone: "danger", value: status.value?.lastWeek.Block ?? 0, label: t("SECURITY_POSTURE.WIDGET.GUARD_BLOCKED") },
  { action: "RequireApproval" as GuardAction, tone: "warn", value: status.value?.lastWeek.RequireApproval ?? 0, label: t("SECURITY_POSTURE.WIDGET.GUARD_APPROVAL") },
  { action: "Notify" as GuardAction, tone: "info", value: status.value?.lastWeek.Notify ?? 0, label: t("SECURITY_POSTURE.WIDGET.GUARD_RECORDED") },
]);

// ---- Blades ----------------------------------------------------------------------------------------------------

/** mode: the mode to show first (0..3, 4 = Custom) */
const openMode = (mode?: number) => openBlade({ name: "SecurityPostureGuardMode", options: { mode } });
const openAccess = () => openBlade({ name: "SecurityPostureGuardAccess" });
const openEvents = (action?: GuardAction) => openBlade({ name: "SecurityPostureGuardEvents", options: { action } });
const openRules = () => openBlade({ name: "SecurityPostureGuardRules", options: { level: level.value } });
function openApprovals() {
  openBlade({ name: "SecurityPostureApprovals", isWorkspace: true });
}

const accessCount = computed(() => (status.value ? status.value.breakGlassUsers.length + status.value.trustedClients.length : 0));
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
    id: "SecurityPostureGuardAccessWidget",
    icon: "lucide-key-round",
    title: "SECURITY_POSTURE.GUARD.ACCESS_WIDGET",
    badge: accessCount,
    loading,
    onClick: openAccess,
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

// ---- Guard screen: the mode in force, what needs a person, the last week ----

.sp-gh {
  display: flex;
  align-items: flex-start;
  gap: 14px;
  padding: 16px;
  border: 1px solid var(--color-primary-200, #b6dcf0);
  border-radius: 12px;
  background: var(--color-primary-50, #eef7fc);

  &__icon {
    flex: none;
    color: var(--color-primary-600, #2a85b8);
  }

  &__text {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  &__label {
    font-size: 12px;
    color: var(--neutrals-600, #4b5563);
  }

  &__name {
    margin: 0;
    font-size: 20px;
    font-weight: 700;
    line-height: 1.2;
  }

  &__what {
    margin: 0;
    font-size: 13px;
    line-height: 1.5;
    color: var(--neutrals-700, #374151);
  }

  &__pending {
    display: flex;
    gap: 6px;
    align-items: flex-start;
    margin: 4px 0 0;
    font-size: 12px;
    color: var(--color-warning-700, #8a5a07);
  }

  &__change {
    flex: none;
  }

  // Observe lets everything through: grey; Strict: amber
  &--0 {
    border-color: var(--neutrals-200, #e5e7eb);
    background: var(--neutrals-50, #f9fafb);

    .sp-gh__icon {
      color: var(--neutrals-500, #6b7280);
    }
  }

  &--2 {
    border-color: var(--color-warning-200, #f6dca8);
    background: var(--color-warning-50, #fdf6e7);

    .sp-gh__icon {
      color: var(--color-warning-600, #c27c0e);
    }
  }

  @container (max-width: 520px) {
    flex-wrap: wrap;

    &__change {
      width: 100%;
    }
  }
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

.sp-kpis.sp-guard-kpis.sp-guard-kpis--3 {
  grid-template-columns: repeat(3, minmax(0, 1fr));
}

.sp-guard-lockdown {
  display: flex;
  gap: 14px;
  align-items: center;
  padding: 14px 16px;
  border-radius: 12px;
  border: 1px solid var(--color-danger-500, #ff4a4a);
  background: var(--color-danger-50, #fff1f1);
  color: var(--color-danger-700, #b71414);

  &__text {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
    font-size: 13px;

    b {
      font-size: 15px;
    }
  }

  @container (max-width: 520px) {
    flex-direction: column;
    align-items: stretch;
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

[dir] .sp-guard-kpis .sp-kpi--on {
  border-color: var(--color-primary-500, #319ed4);
  box-shadow: 0 0 0 1px var(--color-primary-500, #319ed4);
}

.sp-guard-levels {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 8px;

  @container (max-width: 900px) {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }

  @container (max-width: 560px) {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

// two classes: the Admin Shell's `[dir] button` reset outranks a single class
.sp-guard-levels .sp-guard-level {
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

  &:hover {
    border-color: var(--border-strong, #d4d4d4);
  }

  &:focus-visible {
    outline: 2px solid var(--color-primary-500, #319ed4);
    outline-offset: 2px;
  }
}

.sp-guard-level {
  &__head {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  &__preview {
    color: var(--color-primary-500, #319ed4);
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

    // a phone or a narrow blade: the name and the tags are enough, the panel below explains
    @container (max-width: 560px) {
      display: none;
    }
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
      background: var(--bg-muted, #f5f5f5);
      color: var(--fg-1, #404040);
    }

    &--pending {
      background: var(--color-warning-100, #fdf0dc);
      color: var(--color-warning-700, #b5751a);
    }
  }
}

// the card being previewed: a filled background; the one in force: a coloured ring
/* the mode being previewed: a dashed ring, so it reads apart from the solid "current" ring */
.sp-guard-levels .sp-guard-level--chosen {
  background: var(--color-primary-50, #eef7fc);
  border-color: var(--color-primary-500, #319ed4);
  border-style: dashed;
  box-shadow: 0 0 0 1px var(--color-primary-200, #b6dcf0);
}

.sp-guard-levels .sp-guard-level--current {
  border-style: solid;
  border-color: var(--color-primary-500, #319ed4);
  box-shadow: 0 0 0 1px var(--color-primary-500, #319ed4);
  background: var(--bg-surface, #fff);
}

.sp-guard-levels .sp-guard-level--3.sp-guard-level--current {
  border-color: var(--color-danger-500, #ff4a4a);
  box-shadow: 0 0 0 1px var(--color-danger-500, #ff4a4a);

  .sp-guard-level__tag:first-child {
    background: var(--color-danger-600, #ed2020);
  }
}

// the preview of the selected mode
.sp-gp {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px 14px;
  border: 1px solid var(--border-default, #ebebeb);
  border-radius: 12px;
  background: var(--bg-surface, #fff);

  &--danger {
    border-color: var(--color-danger-500, #ff4a4a);
  }

  h4,
  h5 {
    margin: 0;
    font-weight: 700;
    color: var(--fg-strong, #171717);
  }

  h4 {
    font-size: 14px;
  }

  h5 {
    font-size: 13px;
  }

  &__header {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px 10px;
  }

  &__facts {
    display: grid;
    grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
    gap: 10px 16px;
    align-items: start;

    @container (max-width: 600px) {
      grid-template-columns: minmax(0, 1fr);
    }
  }

  &__counts {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }

  &__count {
    display: inline-flex;
    align-items: baseline;
    gap: 6px;
    padding: 4px 10px;
    border-radius: 8px;
    font-size: 13px;

    b {
      font-size: 16px;
      font-variant-numeric: tabular-nums;
    }
  }

  &__kv {
    display: grid;
    grid-template-columns: auto minmax(0, 1fr);
    gap: 4px 12px;
    margin: 0;
    font-size: 13px;

    dt {
      color: var(--fg-2, #737373);
    }

    dd {
      margin: 0;
      overflow-wrap: anywhere;
    }
  }

  &__compare {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 6px;
    padding-top: 10px;
    border-top: 1px solid var(--border-default, #ebebeb);
  }

  &__changes {
    list-style: none;
    margin: 0;
    padding: 0;
    align-self: stretch;
    display: flex;
    flex-direction: column;
    gap: 6px;

    li {
      display: grid;
      grid-template-columns: minmax(0, 1fr) auto;
      gap: 4px 12px;
      align-items: center;
      font-size: 13px;

      @container (max-width: 520px) {
        grid-template-columns: minmax(0, 1fr);
      }
    }
  }

  &__rule {
    display: flex;
    flex-wrap: wrap;
    gap: 2px 8px;
    align-items: baseline;
    min-width: 0;
    overflow-wrap: anywhere;
  }

  &__fromto {
    display: inline-flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
    color: var(--fg-2, #737373);
  }

  &__dir {
    font-size: 12px;
    font-weight: 700;

    &--up {
      color: var(--color-primary-600, #2a86b5);
    }

    &--down {
      color: var(--color-danger-600, #ed2020);
    }
  }

  &__act {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding-top: 10px;
    border-top: 1px solid var(--border-default, #ebebeb);

    > p {
      margin: 0;
    }
  }

  &__second {
    display: flex;
    align-items: center;
    gap: 8px;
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

  &__fields {
    display: grid;
    grid-template-columns: minmax(0, 180px) minmax(0, 1fr);
    gap: 10px;

    @container (max-width: 520px) {
      grid-template-columns: minmax(0, 1fr);
    }
  }
}

// the custom editor: rule, Guarded's action for reference, the choice, last 7 days
.sp-gc {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding-top: 10px;
  border-top: 1px solid var(--border-default, #ebebeb);

  &__table {
    td {
      vertical-align: middle;
    }
  }

  &__rule {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 2px;
    min-width: 0;
    overflow-wrap: anywhere;
  }

  &__row--changed td:first-child {
    box-shadow: inset 3px 0 0 var(--color-primary-500, #319ed4);
    padding-inline-start: 10px;
  }

  &__row--weaker td:first-child {
    box-shadow: inset 3px 0 0 var(--color-warning-500, #f0ad4e);
  }

  &__ref-inline {
    display: none;
  }

  // narrow blade or phone: Guarded's action moves under the rule, the count goes
  @container (max-width: 520px) {
    &__ref,
    &__week {
      display: none;
    }

    &__ref-inline {
      display: inline;
    }
  }
}

[dir] .sp-gc .sp-gc__select {
  min-height: 32px;
  min-width: 112px;
  padding: 4px 8px;
  border: 1px solid var(--border-default, #ebebeb);
  border-radius: 8px;
  font: inherit;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;

  &:focus-visible {
    outline: 2px solid var(--color-primary-500, #319ed4);
    outline-offset: 1px;
  }

  &:disabled {
    cursor: default;
    opacity: 0.8;
  }

  option {
    background: var(--bg-surface, #fff);
    color: var(--fg-1, #404040);
  }
}

// who is let through: two lists side by side, one under the other when narrow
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

.sp-guard-signout {
  display: flex;
  gap: 12px;
  align-items: center;
  justify-content: space-between;
  padding-top: 10px;
  border-top: 1px solid var(--border-default, #ebebeb);

  > div {
    min-width: 0;
  }

  @container (max-width: 520px) {
    flex-direction: column;
    align-items: stretch;
  }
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
