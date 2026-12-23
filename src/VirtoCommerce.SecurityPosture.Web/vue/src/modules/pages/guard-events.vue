<template>
  <VcBlade
    :title="t('SECURITY_POSTURE.GUARD.EVENTS')"
    :subtitle="weekLine"
    :toolbar-items="toolbar"
    :loading="eventsLoading"
    width="60%"
  >
    <VcContainer>
      <div class="sp-page sp-guard">
        <section
          class="sp-guard-events-panel"
          data-tour="guard-events"
        >
          <VcSearchBar
            v-model="bar"
            :fields="fields"
            :views="views"
            :placeholder="t('SECURITY_POSTURE.GUARD.EVENTS_SEARCH')"
            :result-count="eventsLoading ? undefined : total"
            :storage-key="options?.action || options?.keyword ? undefined : 'sp-guard-events'"
          />
          <template v-if="rows.length">
            <!-- a wide blade: a table, the result first, then what, who and on what grounds, the risk and when -->
            <table class="sp-table sp-ge-table">
              <thead>
                <tr>
                  <th class="sp-ge-table__result">{{ t("SECURITY_POSTURE.GUARD.COL_RESULT") }}</th>
                  <th>{{ t("SECURITY_POSTURE.GUARD.COL_EVENT") }}</th>
                  <th class="sp-ge-table__who">{{ t("SECURITY_POSTURE.GUARD.COL_WHO_WHY") }}</th>
                  <th class="sp-ge-table__risk">{{ t("SECURITY_POSTURE.GUARD.COL_RISK") }}</th>
                  <th class="sp-ge-table__when">{{ t("SECURITY_POSTURE.GUARD.COL_WHEN") }}</th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="row in rows"
                  :key="row.event.id"
                  class="sp-ge-row"
                  :class="{ 'is-active': activeChildParam === row.event.id }"
                  tabindex="0"
                  @click="openEvent(row)"
                  @keydown.enter="openEvent(row)"
                >
                  <td>
                    <span
                      class="sp-ge-result"
                      :class="`is-${actionVariant(row.event.action)}`"
                    >
                      <VcIcon
                        :icon="ACTION_ICONS[row.event.action]"
                        size="s"
                        aria-hidden="true"
                      />
                      {{ actionLabel(row.event.action) }}<template v-if="row.count > 1"> ×{{ row.count }}</template>
                    </span>
                    <span
                      v-if="outcomeOf(row.event)"
                      class="sp-guard-outcome"
                      :class="`sp-guard-outcome--${outcomeOf(row.event)!.tone}`"
                      >→ {{ outcomeOf(row.event)!.text }}</span
                    >
                  </td>
                  <td>
                    <span class="sp-ge-title">{{ titleOf(row.event) }}</span>
                    <span
                      v-if="targetOf(row.event)"
                      class="sp-note"
                      >{{ targetOf(row.event) }}</span
                    >
                  </td>
                  <td>
                    <span>{{ row.event.actor ?? t("SECURITY_POSTURE.GUARD.ANONYMOUS") }}</span>
                    <span
                      v-if="groundsOf(row.event)"
                      class="sp-note"
                      >{{ groundsOf(row.event) }}</span
                    >
                  </td>
                  <td>
                    <VcStatus
                      v-if="severityOf(row.event)"
                      :variant="severityVariant(severityOf(row.event)!)"
                      >{{ severityOf(row.event) }}</VcStatus
                    >
                  </td>
                  <td class="sp-ge-table__when">
                    <span :title="formatDateTime(row.event.createdDate)">{{ relative(row.event.createdDate) }}</span>
                    <span class="sp-note">{{ clock(row.event.createdDate) }}</span>
                  </td>
                </tr>
              </tbody>
            </table>

            <!-- a narrow blade (beside the Guard screen or the details): the result as an icon, what happened, when;
                 under it the target, who and on what grounds -->
            <ul class="sp-ge-list">
              <li
                v-for="row in rows"
                :key="row.event.id"
                class="sp-ge-row"
                :class="{ 'is-active': activeChildParam === row.event.id }"
                tabindex="0"
                @click="openEvent(row)"
                @keydown.enter="openEvent(row)"
              >
                <VcIcon
                  class="sp-ge-list__icon"
                  :class="`is-${actionVariant(row.event.action)}`"
                  :icon="ACTION_ICONS[row.event.action]"
                  size="m"
                  :aria-label="actionLabel(row.event.action)"
                  :title="actionLabel(row.event.action)"
                />
                <span class="sp-ge-title">{{ titleOf(row.event) }}<template v-if="row.count > 1"> ×{{ row.count }}</template></span>
                <span
                  class="sp-ge-list__when"
                  :title="formatDateTime(row.event.createdDate)"
                  >{{ relative(row.event.createdDate) }}</span
                >
                <span class="sp-ge-list__meta">{{ metaLine(row.event) }}</span>
              </li>
            </ul>
          </template>
          <EmptyState
            v-else-if="!eventsLoading && filtered"
            icon="lucide-search-x"
            :title="t('SECURITY_POSTURE.GUARD.EVENTS_NO_MATCH')"
            :text="t('SECURITY_POSTURE.GUARD.EVENTS_NO_MATCH_TEXT')"
            :action-label="t('SECURITY_POSTURE.GUARD.EVENTS_CLEAR')"
            action-icon="lucide-filter-x"
            @action="clearFilters"
          />
          <EmptyState
            v-else-if="!eventsLoading"
            icon="lucide-shield-check"
            :title="t('SECURITY_POSTURE.GUARD.EVENTS_EMPTY')"
            :text="t('SECURITY_POSTURE.GUARD.EVENTS_EMPTY_TEXT')"
          />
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
// Guard events: what the guard let through, recorded, sent for approval or blocked, with the request's outcome.
import { notification, useBlade, type IBladeToolbar } from "@vc-shell/framework";
import {
  VcBlade,
  VcContainer,
  VcIcon,
  VcSearchBar,
  VcStatus,
  type SearchBarField,
  type SearchBarState,
  type SearchBarValue,
  type SearchBarView,
} from "@vc-shell/framework/ui";
import { computed, onMounted, ref, watch } from "vue";
import { api, GUARD_ACTIONS, GUARD_OPERATIONS, type GuardAction, type GuardEvent, type GuardEventSearch, type GuardRequest, type GuardStatus, type Severity } from "../api";
import EmptyState from "../components/EmptyState.vue";
import { formatDate, formatDateTime, relative, severityVariant } from "../format";
import { ACTION_ICONS, actionLabel, actionVariant, eventGrounds, eventSeverity, eventTarget, eventTitle, groupRepeats, operationLabel, type EventRow } from "../guard-format";
import { t } from "../i18n";
import { useRefreshOnReturn } from "../refresh-on-return";

defineBlade({ url: "/security-guard-events", name: "SecurityPostureGuardEvents", permissions: ["security-posture:read"] });

const PAGE = 25;

/** action: show only the events with this action */
/** keyword: open on the events of one person (from an event's details opened by a link) */
const { options, openBlade, activeChildParam, exposeToChildren } = useBlade<{ action?: GuardAction; keyword?: string }>();

const status = ref<GuardStatus>();
const weekLine = computed(() =>
  status.value
    ? t("SECURITY_POSTURE.GUARD.WEEK_LINE", {
        blocked: status.value.lastWeek.Block ?? 0,
        recorded: status.value.lastWeek.Notify ?? 0,
      })
    : "",
);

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

// the questions an officer asks of the log: what was stopped, what was let through on an exception, what was only recorded
const views = computed<SearchBarView[]>(() => [
  { id: "all", name: t("SECURITY_POSTURE.GUARD.VIEW_ALL"), values: {}, default: true },
  { id: "blocked", name: t("SECURITY_POSTURE.GUARD.VIEW_BLOCKED"), values: { action: ["Block"] } },
  { id: "allowed", name: t("SECURITY_POSTURE.GUARD.VIEW_ALLOWED"), values: { action: ["Allow"] } },
  { id: "recorded", name: t("SECURITY_POSTURE.GUARD.VIEW_RECORDED"), values: { action: ["Notify"] } },
]);

// opened from a count on the Guard screen: only that action, and the saved filters are left alone
const bar = ref<SearchBarState>({ search: options.value?.keyword ?? "", values: options.value?.action ? { action: [options.value.action] } : {} });
const events = ref<GuardEvent[]>([]);
const total = ref(0);
const eventsLoading = ref(false);

function list(v: SearchBarValue): string[] {
  if (Array.isArray(v)) return v.map(String);
  return typeof v === "string" && v ? [v] : [];
}

function clearFilters() {
  bar.value = { search: "", values: {} };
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

/** the requests behind events (access asked for from a refusal, a mode or operators change), by id */
const requests = ref(new Map<string, GuardRequest>());
async function loadRequests() {
  try {
    const result = await api.guardRequests({ take: 200 });
    requests.value = new Map(result.results.map((r) => [r.id, r]));
  } catch {
    // the outcome next to an event is a hint; the events still show without it
  }
}

const OUTCOME_TONES: Record<string, "success" | "danger" | "info" | "warning"> = {
  Approved: "success",
  Used: "success",
  Rejected: "danger",
  Pending: "warning",
  Expired: "info",
  Revoked: "info",
};
function outcomeOf(e: GuardEvent) {
  const id = e.requestId;
  const r = id ? requests.value.get(id) : undefined;
  if (!r) return undefined;
  let text: string;
  switch (r.state) {
    case "Approved":
      text = r.decidedBy ? t("SECURITY_POSTURE.GUARD.OUTCOME_APPROVED_BY", { user: r.decidedBy }) : t("SECURITY_POSTURE.GUARD.OUTCOME_APPROVED");
      break;
    case "Used":
      text = r.decidedBy ? t("SECURITY_POSTURE.GUARD.OUTCOME_USED_BY", { user: r.decidedBy }) : t("SECURITY_POSTURE.GUARD.OUTCOME_USED");
      break;
    case "Rejected":
      text = r.decidedBy ? t("SECURITY_POSTURE.GUARD.OUTCOME_REJECTED_BY", { user: r.decidedBy }) : t("SECURITY_POSTURE.GUARD.OUTCOME_REJECTED");
      break;
    case "Pending":
      // the action chip already says it waits for approval
      return undefined;
    case "Revoked":
      text = t("SECURITY_POSTURE.GUARD.OUTCOME_REVOKED");
      break;
    default:
      text = t("SECURITY_POSTURE.GUARD.OUTCOME_EXPIRED");
  }
  return { text, tone: OUTCOME_TONES[r.state] ?? "info", number: r.number };
}

let eventsRequest = 0;
async function reloadEvents() {
  const id = ++eventsRequest;
  eventsLoading.value = true;
  try {
    const [result] = await Promise.all([api.guardEvents(criteria(0)), loadRequests()]);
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

async function refresh() {
  status.value = await api.guardStatus().catch(() => status.value);
  await reloadEvents();
}

const toolbar = computed<IBladeToolbar[]>(() => []);

// ---- Rows --------------------------------------------------------------------------------------------------------

/** repeats of one person, rule, target and result close together are one row: "Blocked ×3" */
const rows = computed<EventRow[]>(() => groupRepeats(events.value));

const titleOf = eventTitle;
const targetOf = eventTarget;
const severityOf = (e: GuardEvent) => eventSeverity(e) as Severity | undefined;
/** on what grounds: let through as a permanent operator or with access, stopped as not an operator; then the request's fate */
const groundsOf = (e: GuardEvent) => [eventGrounds(e), e.ipAddress].filter(Boolean).join(" · ");
const metaLine = (e: GuardEvent) =>
  [targetOf(e), e.actor ?? t("SECURITY_POSTURE.GUARD.ANONYMOUS"), eventGrounds(e), outcomeOf(e)?.text].filter(Boolean).join(" · ");

/** the time of day for today's events, the date for older ones */
function clock(date: string) {
  const d = new Date(date);
  return d.toDateString() === new Date().toDateString() ? d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : formatDate(date);
}

function openEvent(row: EventRow) {
  openBlade({ name: "SecurityPostureGuardEvent", param: row.event.id, options: { event: row.event, repeats: row.items } });
}

/** "All events of leo.park" from the details: the search shows that person */
function filterByActor(actor: string) {
  bar.value = { search: actor, values: {} };
}
exposeToChildren({ filterByActor, reload: refresh });

onMounted(() => {
  void api
    .guardStatus()
    .then((s) => (status.value = s))
    .catch(() => undefined);
  queueReloadEvents();
});

useRefreshOnReturn(refresh);
</script>

<style lang="scss">
// The log in two shapes: a table on a wide blade, a compact list on a narrow one (beside the Guard screen or the
// details). Both show the same rows; the container decides which one is visible.
.sp-ge-table {
  display: none;
  width: 100%;
  table-layout: fixed;

  th,
  td {
    vertical-align: top;
  }

  td > span {
    display: block;
    min-width: 0;
    overflow-wrap: anywhere;
  }

  &__result {
    width: 150px;
  }

  &__who {
    width: 26%;
  }

  &__risk {
    width: 96px;
  }

  &__when {
    width: 96px;
    text-align: end;
    white-space: nowrap;
  }
}

.sp-ge-row {
  cursor: pointer;

  &:hover {
    background: var(--neutrals-50, #f9fafb);
  }

  &:focus-visible {
    outline: 2px solid var(--primary-500, #319ed4);
    outline-offset: -2px;
  }

  &.is-active {
    background: var(--primary-50, #eef6fd);
  }
}

.sp-ge-title {
  font-weight: 600;
  color: var(--neutrals-900, #111827);
}

.sp-ge-result {
  display: inline-flex !important;
  align-items: center;
  gap: 6px;
  font-weight: 600;
  white-space: nowrap;
}

.sp-ge-result,
.sp-ge-list__icon {
  &.is-success {
    color: var(--success-600, #3a8558);
  }

  &.is-danger {
    color: var(--danger-600, #ed2020);
  }

  &.is-warning {
    color: var(--warning-600, #d08a1e);
  }

  &.is-info {
    color: var(--neutrals-500, #6b7280);
  }
}

.sp-ge-list {
  margin: 0;
  padding: 0;
  list-style: none;

  .sp-ge-row {
    display: grid;
    grid-template-columns: 20px minmax(0, 1fr) auto;
    column-gap: 10px;
    row-gap: 2px;
    align-items: start;
    padding: 9px 8px;
    border-bottom: 1px solid var(--neutrals-100, #f3f4f6);
  }

  &__icon {
    margin-top: 1px;
  }

  &__when {
    font-size: 12px;
    color: var(--neutrals-500, #6b7280);
    white-space: nowrap;
    text-align: end;
  }

  &__meta {
    grid-column: 2 / -1;
    font-size: 13px;
    color: var(--neutrals-600, #4b5563);
    overflow-wrap: anywhere;
  }
}

@container (min-width: 720px) {
  .sp-ge-table {
    display: table;
  }

  .sp-ge-list {
    display: none;
  }
}
</style>
