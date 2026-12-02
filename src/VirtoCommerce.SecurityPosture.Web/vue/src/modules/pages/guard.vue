<template>
  <VcBlade
    :title="t('SECURITY_POSTURE.GUARD.TITLE')"
    :subtitle="subtitle"
    :toolbar-items="toolbar"
    :loading="loading"
    width="60%"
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
            @click="requestEndLockdown"
            >{{ isBreakGlass ? t("SECURITY_POSTURE.GUARD.END_LOCKDOWN_NOW") : t("SECURITY_POSTURE.GUARD.REQUEST_END_LOCKDOWN") }}</VcButton
          >
        </section>

        <VcBanner
          v-if="pendingLevel"
          variant="info"
          icon="lucide-hourglass"
        >
          {{
            t("SECURITY_POSTURE.GUARD.LEVEL_REQUEST_WAITING", {
              level: levelName(guardLevelIndex(pendingLevel.level)),
              number: pendingLevel.number,
              user: pendingLevel.requestedBy,
              when: relative(pendingLevel.createdDate),
            })
          }}
          <button
            type="button"
            class="sp-link"
            @click="openApprovals"
          >
            {{ t("SECURITY_POSTURE.GUARD.OPEN_APPROVALS") }}
          </button>
        </VcBanner>

        <VcBanner
          v-if="noBreakGlass"
          variant="warning"
          icon="lucide-triangle-alert"
        >
          {{ t("SECURITY_POSTURE.GUARD.NO_BREAK_GLASS") }}
        </VcBanner>

        <!-- Levels -->
        <section
          v-if="status"
          class="sp-panel"
          data-tour="guard-levels"
        >
          <header class="sp-panel__header">
            <h3>{{ t("SECURITY_POSTURE.GUARD.LEVELS") }}</h3>
            <span class="sp-note">{{ canManage ? t("SECURITY_POSTURE.GUARD.LEVELS_HINT") : t("SECURITY_POSTURE.GUARD.LEVELS_READ_ONLY") }}</span>
          </header>
          <div
            class="sp-guard-levels"
            role="radiogroup"
            :aria-label="t('SECURITY_POSTURE.GUARD.LEVELS')"
          >
            <button
              v-for="i in [0, 1, 2, 3]"
              :key="i"
              type="button"
              role="radio"
              class="sp-guard-level"
              :class="[`sp-guard-level--${i}`, { 'sp-guard-level--current': i === level, 'sp-guard-level--chosen': i === chosen }]"
              :aria-checked="i === level"
              :disabled="!canChoose(i)"
              :title="levelBlockedReason(i)"
              @click="choose(i)"
            >
              <span class="sp-guard-level__head">
                <VcIcon
                  :icon="LEVEL_ICONS[i]"
                  size="s"
                />
                <span class="sp-guard-level__name">{{ levelName(i) }}</span>
                <span class="sp-guard-level__number">{{ i }}</span>
              </span>
              <span class="sp-guard-level__text">{{ levelText(i) }}</span>
              <span
                v-if="i === level"
                class="sp-guard-level__tag"
                >{{ t("SECURITY_POSTURE.GUARD.CURRENT") }}</span
              >
              <span
                v-else-if="pendingLevel && guardLevelIndex(pendingLevel.level) === i"
                class="sp-guard-level__tag sp-guard-level__tag--pending"
                >{{ t("SECURITY_POSTURE.GUARD.REQUESTED_TAG", { number: pendingLevel.number }) }}</span
              >
            </button>
          </div>

          <!-- Lockdown: hours and a warning -->
          <div
            v-if="chosen === 3"
            class="sp-guard-confirm sp-guard-confirm--danger"
          >
            <h4>{{ t("SECURITY_POSTURE.GUARD.LOCKDOWN_CONFIRM_TITLE") }}</h4>
            <VcBanner
              variant="danger"
              icon="lucide-octagon-alert"
            >
              {{ t("SECURITY_POSTURE.GUARD.LOCKDOWN_WARNING", { users: status.breakGlassUsers.join(", ") }) }}
            </VcBanner>
            <div class="sp-guard-confirm__fields">
              <VcInput
                v-model="hours"
                type="number"
                :label="t('SECURITY_POSTURE.GUARD.LOCKDOWN_HOURS')"
              />
              <VcInput
                v-model="comment"
                :label="t('SECURITY_POSTURE.GUARD.COMMENT')"
                :placeholder="t('SECURITY_POSTURE.GUARD.LOCKDOWN_COMMENT_PLACEHOLDER')"
              />
            </div>
            <p class="sp-note">{{ t("SECURITY_POSTURE.GUARD.LOCKDOWN_ENDS", { date: lockdownEndPreview }) }}</p>
            <div class="sp-actions">
              <VcButton
                variant="danger"
                icon="lucide-lock"
                :disabled="!validHours"
                :loading="busy === 'level'"
                @click="change(3)"
                >{{ t("SECURITY_POSTURE.GUARD.START_LOCKDOWN") }}</VcButton
              >
              <VcButton
                variant="ghost"
                @click="chosen = undefined"
                >{{ t("SECURITY_POSTURE.GUARD.CANCEL") }}</VcButton
              >
            </div>
          </div>

          <!-- Lowering: one person asks, another approves (break-glass may leave lockdown alone) -->
          <div
            v-else-if="chosen !== undefined && chosen < level"
            class="sp-guard-confirm"
          >
            <h4>{{ t("SECURITY_POSTURE.GUARD.LOWER_TITLE", { level: levelName(chosen) }) }}</h4>
            <p class="sp-note">
              {{ lowersAtOnce ? t("SECURITY_POSTURE.GUARD.LOWER_BREAK_GLASS") : t("SECURITY_POSTURE.GUARD.LOWER_EXPLAINED") }}
            </p>
            <VcInput
              v-model="comment"
              :label="t('SECURITY_POSTURE.GUARD.COMMENT')"
              :placeholder="t('SECURITY_POSTURE.GUARD.LOWER_COMMENT_PLACEHOLDER')"
            />
            <div class="sp-actions">
              <VcButton
                icon="lucide-send"
                :loading="busy === 'level'"
                @click="change(chosen)"
                >{{ lowersAtOnce ? t("SECURITY_POSTURE.GUARD.LOWER_NOW") : t("SECURITY_POSTURE.GUARD.ASK_APPROVAL") }}</VcButton
              >
              <VcButton
                variant="ghost"
                @click="chosen = undefined"
                >{{ t("SECURITY_POSTURE.GUARD.CANCEL") }}</VcButton
              >
            </div>
          </div>
        </section>

        <!-- Who is let through -->
        <section
          v-if="status"
          class="sp-panel"
        >
          <header class="sp-panel__header">
            <h3>{{ t("SECURITY_POSTURE.GUARD.LET_THROUGH") }}</h3>
          </header>
          <dl class="sp-kv">
            <dt>{{ t("SECURITY_POSTURE.GUARD.BREAK_GLASS") }}</dt>
            <dd>
              <span
                v-if="status.breakGlassUsers.length"
                class="sp-guard-names"
              >
                <span
                  v-for="u in status.breakGlassUsers"
                  :key="u"
                  class="sp-guard-name"
                  >{{ u }}</span
                >
              </span>
              <span
                v-else
                class="sp-guard-missing"
                >{{ t("SECURITY_POSTURE.GUARD.NONE_SET") }}</span
              >
            </dd>
            <dt>{{ t("SECURITY_POSTURE.GUARD.TRUSTED_CLIENTS") }}</dt>
            <dd>
              <span
                v-if="status.trustedClients.length"
                class="sp-guard-names"
              >
                <span
                  v-for="c in status.trustedClients"
                  :key="c"
                  class="sp-guard-name"
                  >{{ c }}</span
                >
              </span>
              <template v-else>{{ t("SECURITY_POSTURE.GUARD.NONE") }}</template>
            </dd>
            <dt>{{ t("SECURITY_POSTURE.GUARD.PERMITS") }}</dt>
            <dd>{{ t("SECURITY_POSTURE.GUARD.PERMIT_MINUTES", { minutes: status.permitMinutes }) }}</dd>
          </dl>
          <p class="sp-note">{{ t("SECURITY_POSTURE.GUARD.WHERE_TO_CHANGE") }}</p>

          <div
            v-if="canManage && level >= 2"
            class="sp-guard-signout"
          >
            <div>
              <b>{{ t("SECURITY_POSTURE.GUARD.SIGN_OUT_TITLE") }}</b>
              <p class="sp-note">{{ t("SECURITY_POSTURE.GUARD.SIGN_OUT_TEXT") }}</p>
            </div>
            <VcButton
              variant="outline"
              icon="lucide-log-out"
              :loading="busy === 'signout'"
              @click="signOutEveryone"
              >{{ t("SECURITY_POSTURE.GUARD.SIGN_OUT_BUTTON") }}</VcButton
            >
          </div>
        </section>

        <!-- Recent guard events -->
        <section
          class="sp-panel"
          data-tour="guard-events"
        >
          <header class="sp-panel__header">
            <h3>{{ t("SECURITY_POSTURE.GUARD.EVENTS") }}</h3>
            <span
              v-if="status"
              class="sp-note"
              >{{ weekLine }}</span
            >
          </header>
          <VcSearchBar
            v-model="bar"
            :fields="fields"
            :placeholder="t('SECURITY_POSTURE.GUARD.EVENTS_SEARCH')"
            :result-count="eventsLoading ? undefined : total"
            storage-key="sp-guard-events"
          />
          <div
            v-if="events.length"
            class="sp-scroll"
          >
            <table class="sp-table sp-table--stack sp-guard-events">
              <thead>
                <tr>
                  <th>{{ t("SECURITY_POSTURE.GUARD.COL_ACTION") }}</th>
                  <th>{{ t("SECURITY_POSTURE.GUARD.COL_WHAT") }}</th>
                  <th>{{ t("SECURITY_POSTURE.GUARD.COL_WHO") }}</th>
                  <th>{{ t("SECURITY_POSTURE.GUARD.COL_WHEN") }}</th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="e in events"
                  :key="e.id"
                >
                  <td :data-label="t('SECURITY_POSTURE.GUARD.COL_ACTION')">
                    <span class="sp-guard-events__badge">
                      <VcStatus :variant="actionVariant(e.action)">{{ eventLabel(e) }}</VcStatus>
                      <span
                        v-if="e.afterTheFact"
                        class="sp-note"
                        >{{ t("SECURITY_POSTURE.GUARD.AFTER_THE_FACT") }}</span
                      >
                    </span>
                  </td>
                  <td :data-label="t('SECURITY_POSTURE.GUARD.COL_WHAT')">
                    <span class="sp-guard-events__what">
                      <b v-if="e.ruleTitle || e.ruleId">{{ e.ruleTitle ?? e.ruleId }}</b>
                      <span>{{ e.summary ?? [operationLabel(e.operation), e.targetName ?? e.targetKey].filter(Boolean).join(": ") }}</span>
                      <span class="sp-note">{{ operationLabel(e.operation) }}<template v-if="e.ruleId"> · {{ e.ruleId }}</template> · {{ levelName(guardLevelIndex(e.level)) }}</span>
                    </span>
                  </td>
                  <td
                    class="sp-guard-events__who"
                    :data-label="t('SECURITY_POSTURE.GUARD.COL_WHO')"
                  >
                    <span class="sp-guard-events__what">
                      <span>{{ e.actor ?? t("SECURITY_POSTURE.GUARD.ANONYMOUS") }}</span>
                      <span
                        v-if="e.client || e.ipAddress"
                        class="sp-note"
                        >{{ [e.client, e.ipAddress].filter(Boolean).join(" · ") }}</span
                      >
                    </span>
                  </td>
                  <td
                    class="sp-guard-events__when"
                    :data-label="t('SECURITY_POSTURE.GUARD.COL_WHEN')"
                  >
                    <span :title="formatDateTime(e.createdDate)">{{ relative(e.createdDate) }}</span>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <p
            v-else-if="!eventsLoading"
            class="sp-empty"
          >
            {{ filtered ? t("SECURITY_POSTURE.GUARD.EVENTS_NO_MATCH") : t("SECURITY_POSTURE.GUARD.EVENTS_EMPTY") }}
          </p>
          <button
            v-if="events.length < total"
            type="button"
            class="sp-link"
            @click="loadMore"
          >
            {{ t("SECURITY_POSTURE.GUARD.SHOW_MORE", { count: Math.min(PAGE, total - events.length) }) }}
          </button>
        </section>
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
import { notification, useBlade, useBladeWidgets, usePermissions, usePopup, useUser, type IBladeToolbar } from "@vc-shell/framework";
import { VcBanner, VcBlade, VcButton, VcContainer, VcIcon, VcInput, VcSearchBar, VcStatus, type SearchBarField, type SearchBarState, type SearchBarValue } from "@vc-shell/framework/ui";
import { computed, onMounted, ref, watch } from "vue";
import { api, GUARD_ACTIONS, GUARD_OPERATIONS, guardLevelIndex, revokedCount, type GuardAction, type GuardEvent, type GuardEventSearch, type GuardStatus } from "../api";
import { formatDateTime, relative } from "../format";
import { actionVariant, eventLabel, LEVEL_ICONS, levelKey, levelName, levelText, operationLabel, sameUser } from "../guard-format";
import { t } from "../i18n";
import { useRefreshOnReturn } from "../refresh-on-return";

defineBlade({ url: "/security-guard", name: "SecurityPostureGuard", isWorkspace: true, permissions: ["security-posture:read"] });

const PAGE = 25;
const DEFAULT_LOCKDOWN_HOURS = 24;

const { openBlade, exposeToChildren } = useBlade();
const { hasAccess } = usePermissions();
const { user } = useUser();
const { showConfirmation } = usePopup();

const status = ref<GuardStatus>();
const loading = ref(false);
const loadError = ref<string>();
const busy = ref<"level" | "signout">();

const canManage = computed(() => hasAccess("security-posture:manage"));
const level = computed(() => guardLevelIndex(status.value?.level));
const inLockdown = computed(() => level.value === 3);
const pendingLevel = computed(() => status.value?.pendingLevelRequest ?? undefined);
const noBreakGlass = computed(() => !!status.value && !status.value.breakGlassUsers.length);
const isBreakGlass = computed(() => !!status.value?.breakGlassUsers.some((u) => sameUser(u, user.value?.userName)));

const subtitle = computed(() => (status.value ? t("SECURITY_POSTURE.GUARD.SUBTITLE", { level: level.value, name: levelName(level.value) }) : ""));

const weekLine = computed(() =>
  t("SECURITY_POSTURE.GUARD.WEEK_LINE", {
    blocked: status.value?.lastWeek.Block ?? 0,
    waiting: status.value?.lastWeek.RequireApproval ?? 0,
    recorded: status.value?.lastWeek.Notify ?? 0,
  }),
);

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

// ---- Level -----------------------------------------------------------------------------------------------------

/** the level a panel is open for: lockdown (hours + warning) or a lower level (a request) */
const chosen = ref<number>();
const hours = ref<string | number | Date | null | undefined>(DEFAULT_LOCKDOWN_HOURS);
const comment = ref<string | number | Date | null | undefined>("");

const hoursValue = computed(() => Number(hours.value));
const validHours = computed(() => Number.isFinite(hoursValue.value) && hoursValue.value >= 1 && hoursValue.value <= 24 * 30);
const lockdownEndPreview = computed(() => (validHours.value ? formatDateTime(new Date(Date.now() + hoursValue.value * 3_600_000).toISOString()) : "—"));
// a break-glass account may leave lockdown alone; everything else lowered waits for another person
const lowersAtOnce = computed(() => inLockdown.value && isBreakGlass.value);

function levelBlockedReason(index: number): string | undefined {
  if (!canManage.value) return t("SECURITY_POSTURE.GUARD.NEEDS_MANAGE");
  if (index === 3 && noBreakGlass.value) return t("SECURITY_POSTURE.GUARD.NO_BREAK_GLASS_SHORT");
  return undefined;
}

function canChoose(index: number): boolean {
  return canManage.value && index !== level.value && !(index === 3 && noBreakGlass.value) && busy.value !== "level";
}

async function choose(index: number) {
  if (!canChoose(index)) return;
  comment.value = "";
  if (index === 3) {
    hours.value = status.value?.lockdownHours ?? DEFAULT_LOCKDOWN_HOURS;
    chosen.value = 3;
    return;
  }
  if (index > level.value) {
    chosen.value = undefined;
    const ok = await showConfirmation(t("SECURITY_POSTURE.GUARD.RAISE_CONFIRM", { level: levelName(index), text: levelText(index) }));
    if (ok) await change(index);
    return;
  }
  chosen.value = index;
}

function requestEndLockdown() {
  // back to the default level; another card can still be picked before sending
  void choose(1);
}

async function change(index: number) {
  busy.value = "level";
  try {
    const text = String(comment.value ?? "").trim();
    const result = await api.setGuardLevel({
      level: levelKey(index),
      comment: text || undefined,
      hours: index === 3 ? hoursValue.value : undefined,
    });
    status.value = result;
    chosen.value = undefined;
    const now = guardLevelIndex(result.level);
    if (now === index) {
      notification.success(t("SECURITY_POSTURE.GUARD.LEVEL_CHANGED", { level: levelName(index) }));
    } else if (result.pendingLevelRequest) {
      notification.success(t("SECURITY_POSTURE.GUARD.LEVEL_REQUESTED", { level: levelName(index), number: result.pendingLevelRequest.number }));
    }
    if (index === 3) void reloadEvents();
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    busy.value = undefined;
  }
}

async function signOutEveryone() {
  const users = status.value?.breakGlassUsers.join(", ") || t("SECURITY_POSTURE.GUARD.NONE");
  if (!(await showConfirmation(t("SECURITY_POSTURE.GUARD.SIGN_OUT_CONFIRM", { users })))) return;
  busy.value = "signout";
  try {
    const count = revokedCount(await api.revokeGuardSessions());
    notification.success(count === undefined ? t("SECURITY_POSTURE.GUARD.SIGNED_OUT") : t("SECURITY_POSTURE.GUARD.SIGNED_OUT_COUNT", { count }));
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    busy.value = undefined;
  }
}

function openApprovals() {
  openBlade({ name: "SecurityPostureApprovals", isWorkspace: true });
}

// ---- Events ----------------------------------------------------------------------------------------------------

const ACTION_FILTER_KEYS: Record<GuardAction, string> = {
  Block: "SECURITY_POSTURE.GUARD.ACTION_BLOCK",
  RequireApproval: "SECURITY_POSTURE.GUARD.ACTION_APPROVAL",
  Notify: "SECURITY_POSTURE.GUARD.ACTION_NOTIFY",
  Allow: "SECURITY_POSTURE.GUARD.ACTION_ALLOW",
};

const fields = computed<SearchBarField[]>(() => [
  {
    id: "action",
    label: t("SECURITY_POSTURE.GUARD.FILTER_ACTION"),
    filter: { options: GUARD_ACTIONS.map((a) => ({ value: a, label: t(ACTION_FILTER_KEYS[a]) })), multiple: true },
  },
  {
    id: "operation",
    label: t("SECURITY_POSTURE.GUARD.FILTER_OPERATION"),
    filter: { options: GUARD_OPERATIONS.map((o) => ({ value: o, label: operationLabel(o) })) },
  },
]);

const bar = ref<SearchBarState>({ search: "", values: {} });
const events = ref<GuardEvent[]>([]);
const total = ref(0);
const eventsLoading = ref(false);

function list(v: SearchBarValue): string[] {
  if (Array.isArray(v)) return v.map(String);
  return typeof v === "string" && v ? [v] : [];
}

const filtered = computed(() => !!bar.value.search.trim() || Object.values(bar.value.values).some((v) => list(v).length));

function criteria(skip: number): GuardEventSearch {
  const actions = list(bar.value.values.action) as GuardAction[];
  return {
    keyword: bar.value.search.trim() || undefined,
    actions: actions.length ? actions : undefined,
    operation: list(bar.value.values.operation)[0],
    skip,
    take: PAGE,
  };
}

let eventsRequest = 0;
async function reloadEvents() {
  const id = ++eventsRequest;
  eventsLoading.value = true;
  try {
    const result = await api.guardEvents(criteria(0));
    if (id !== eventsRequest) return;
    events.value = result.results;
    total.value = result.totalCount;
  } catch (error) {
    if (id === eventsRequest) notification.error(t("SECURITY_POSTURE.GUARD.EVENTS_LOAD_FAILED", { error: (error as Error).message }));
  } finally {
    if (id === eventsRequest) eventsLoading.value = false;
  }
}

async function loadMore() {
  const id = eventsRequest;
  try {
    const result = await api.guardEvents(criteria(events.value.length));
    if (id === eventsRequest) events.value = [...events.value, ...result.results];
  } catch (error) {
    notification.error(t("SECURITY_POSTURE.GUARD.EVENTS_LOAD_FAILED", { error: (error as Error).message }));
  }
}

// the bar restores its saved filters while it sets up: one load for all of that
let queued = false;
function queueReloadEvents() {
  if (queued) return;
  queued = true;
  queueMicrotask(() => {
    queued = false;
    void reloadEvents();
  });
}
watch(() => JSON.stringify([bar.value.search, bar.value.values]), queueReloadEvents);

// ---- Rules widget, toolbar -------------------------------------------------------------------------------------

const openRules = () => openBlade({ name: "SecurityPostureGuardRules", options: { level: level.value } });
const rulesBadge = computed(() => status.value?.rules.length ?? 0);

// Title is a translation key: the widget bar translates it. The tour finds this widget by its id
// (tour.ts maps the "guard-rules-widget" anchor to [data-widget-id]).
useBladeWidgets([
  {
    id: "SecurityPostureGuardRulesWidget",
    icon: "lucide-list-checks",
    title: "SECURITY_POSTURE.GUARD.RULES_WIDGET",
    badge: rulesBadge,
    loading,
    onClick: openRules,
    onRefresh: load,
  },
]);

async function refresh() {
  await Promise.all([load(), reloadEvents()]);
}

exposeToChildren({ reload: refresh });

const toolbar = computed<IBladeToolbar[]>(() => [
]);

onMounted(() => {
  void load();
  queueReloadEvents();
});

useRefreshOnReturn(refresh);
</script>

<style lang="scss">
@use "../styles/shared";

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

.sp-guard-levels {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;

  @container (max-width: 860px) {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  @container (max-width: 420px) {
    grid-template-columns: minmax(0, 1fr);
  }
}

// two classes: the Admin Shell's `[dir] button` reset outranks a single class
.sp-guard-levels .sp-guard-level {
  position: relative;
  display: flex;
  flex-direction: column;
  align-items: stretch;
  gap: 6px;
  padding: 12px 14px;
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

  &:disabled:not(.sp-guard-level--current) {
    opacity: 0.65;
  }
}

.sp-guard-level {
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
  }

  &__number {
    font-size: 12px;
    font-variant-numeric: tabular-nums;
    color: var(--fg-2, #737373);
  }

  &__text {
    font-size: 12px;
    line-height: 1.4;
    color: var(--fg-2, #737373);
  }

  &__tag {
    align-self: flex-start;
    padding: 1px 8px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 700;
    background: var(--color-primary-500, #319ed4);
    color: var(--fg-on-primary, #fff);

    &--pending {
      background: var(--color-warning-100, #fdf0dc);
      color: var(--color-warning-700, #b5751a);
    }
  }

  &--chosen {
    border-style: dashed;
  }
}

.sp-guard-levels .sp-guard-level--current {
  border-color: var(--color-primary-500, #319ed4);
  box-shadow: 0 0 0 1px var(--color-primary-500, #319ed4);
  background: var(--bg-surface, #fff);
}

.sp-guard-levels .sp-guard-level--3.sp-guard-level--current {
  border-color: var(--color-danger-500, #ff4a4a);
  box-shadow: 0 0 0 1px var(--color-danger-500, #ff4a4a);

  .sp-guard-level__tag {
    background: var(--color-danger-600, #ed2020);
  }
}

.sp-guard-confirm {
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

  h4 {
    margin: 0;
    font-size: 14px;
    font-weight: 700;
    color: var(--fg-strong, #171717);
  }

  &__fields {
    display: grid;
    grid-template-columns: minmax(0, 160px) minmax(0, 1fr);
    gap: 10px;

    @container (max-width: 520px) {
      grid-template-columns: minmax(0, 1fr);
    }
  }
}

.sp-guard-names {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.sp-guard-name {
  padding: 1px 8px;
  border-radius: 6px;
  border: 1px solid var(--border-default, #ebebeb);
  background: var(--bg-subtle, #fafafa);
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 12px;
}

.sp-guard-missing {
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
</style>
