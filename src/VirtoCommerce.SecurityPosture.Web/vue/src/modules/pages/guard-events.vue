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
            :placeholder="t('SECURITY_POSTURE.GUARD.EVENTS_SEARCH')"
            :result-count="eventsLoading ? undefined : total"
            :storage-key="options?.action ? undefined : 'sp-guard-events'"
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
                        v-if="outcomeOf(e)"
                        class="sp-guard-outcome"
                        :class="`sp-guard-outcome--${outcomeOf(e)!.tone}`"
                        :title="outcomeOf(e)!.number"
                        >→ {{ outcomeOf(e)!.text }}</span
                      >
                      <span
                        v-if="e.afterTheFact"
                        class="sp-note"
                        >{{ t("SECURITY_POSTURE.GUARD.AFTER_THE_FACT") }}</span
                      >
                    </span>
                  </td>
                  <td :data-label="t('SECURITY_POSTURE.GUARD.COL_WHAT')">
                    <span class="sp-guard-events__what">
                      <b v-if="e.ruleTitle || e.ruleId">{{ e.ruleTitle ?? ruleKey(e.ruleId) }}</b>
                      <span>{{ e.summary ?? [operationLabel(e.operation), e.targetName ?? e.targetKey].filter(Boolean).join(": ") }}</span>
                      <span class="sp-note"
                        >{{ operationLabel(e.operation) }}<template v-if="e.ruleId"> · {{ ruleKey(e.ruleId) }}</template> · {{ modeName(e.mode) }}</span
                      >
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
import { VcBlade, VcContainer, VcSearchBar, VcStatus, type SearchBarField, type SearchBarState, type SearchBarValue } from "@vc-shell/framework/ui";
import { computed, onMounted, ref, watch } from "vue";
import { api, GUARD_ACTIONS, GUARD_OPERATIONS, type GuardAction, type GuardEvent, type GuardEventSearch, type GuardRequest, type GuardStatus } from "../api";
import EmptyState from "../components/EmptyState.vue";
import { formatDateTime, relative } from "../format";
import { actionVariant, eventLabel, modeName, operationLabel, ruleKey } from "../guard-format";
import { t } from "../i18n";
import { useRefreshOnReturn } from "../refresh-on-return";

defineBlade({ url: "/security-guard-events", name: "SecurityPostureGuardEvents", permissions: ["security-posture:read"] });

const PAGE = 25;

/** action: show only the events with this action */
const { options } = useBlade<{ action?: GuardAction }>();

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

// opened from a count on the Guard screen: only that action, and the saved filters are left alone
const bar = ref<SearchBarState>({ search: "", values: options.value?.action ? { action: [options.value.action] } : {} });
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

onMounted(() => {
  void api
    .guardStatus()
    .then((s) => (status.value = s))
    .catch(() => undefined);
  queueReloadEvents();
});

useRefreshOnReturn(refresh);
</script>
