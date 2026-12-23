<template>
  <VcBlade
    :title="t('SECURITY_POSTURE.FINDINGS.TITLE')"
    :subtitle="t('SECURITY_POSTURE.FINDINGS.SUBTITLE', { total, state: stateLabel.toLowerCase() })"
    :toolbar-items="toolbar"
    :loading="loading"
    width="50%"
  >
    <VcContainer>
      <div class="sp-page">
        <div
          class="sp-findings-search"
          data-tour="findings-search"
        >
          <VcSearchBar
            v-model="bar"
            :fields="fields"
            :views="views"
            :placeholder="t('SECURITY_POSTURE.FINDINGS.SEARCH_PLACEHOLDER')"
            :result-count="loading ? undefined : total"
            storage-key="sp-findings"
          />
        </div>

        <section class="sp-panel" data-tour="findings-list">
          <FindingList
            v-if="rows.length"
            :items="rows"
            :active-id="activeChildParam"
            @open="openFinding"
          />
          <EmptyState
            v-else-if="!loading && nothingOpen"
            icon="lucide-shield-check"
            :title="t('SECURITY_POSTURE.FINDINGS.NO_OPEN')"
            :text="t('SECURITY_POSTURE.FINDINGS.NO_OPEN_TEXT')"
          />
          <EmptyState
            v-else-if="!loading"
            icon="lucide-search-x"
            :title="t('SECURITY_POSTURE.FINDINGS.NO_MATCH')"
            :text="t('SECURITY_POSTURE.FINDINGS.NO_MATCH_TEXT')"
            :action-label="t('SECURITY_POSTURE.EMPTY.CLEAR_FILTERS')"
            action-icon="lucide-filter-x"
            @action="clearFilters"
          />
          <button
            v-if="items.length < total"
            type="button"
            class="sp-link"
            @click="loadMore"
          >
            {{ t("SECURITY_POSTURE.FINDINGS.SHOW_MORE", { count: Math.min(PAGE, total - items.length) }) }}
          </button>
        </section>
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
import { notification, useBlade, type IBladeToolbar } from "@vc-shell/framework";
import { VcBlade, VcContainer, VcSearchBar, type SearchBarField, type SearchBarState, type SearchBarValue, type SearchBarView } from "@vc-shell/framework/ui";
import { computed, onMounted, ref, watch } from "vue";
import { api, type Finding, type FindingSearch, type FindingState, type Severity } from "../api";
import EmptyState from "../components/EmptyState.vue";
import FindingList from "../components/FindingList.vue";
import { CATEGORIES, CATEGORY_LABELS, daysUntil } from "../format";
import { printFindingsReport } from "../findings-report";
import { t } from "../i18n";
import { useRefreshOnReturn } from "../refresh-on-return";

defineBlade({ url: "/security-findings", name: "SecurityPostureFindings", isWorkspace: true, permissions: ["security-posture:read"] });

const PAGE = 30;
// "Open" and "Past due" are not finding states on the server (onlyOpen / pastDue), the rest are; no state means all of them
const STATES = [
  { id: "Open", label: "SECURITY_POSTURE.FINDINGS.STATE_OPEN" },
  { id: "Regressed", label: "SECURITY_POSTURE.FINDINGS.STATE_REGRESSED" },
  { id: "PastDue", label: "SECURITY_POSTURE.FINDINGS.STATE_PAST_DUE" },
  { id: "RiskAccepted", label: "SECURITY_POSTURE.FINDINGS.STATE_RISK_ACCEPTED" },
  { id: "Resolved", label: "SECURITY_POSTURE.FINDINGS.STATE_RESOLVED" },
];
const SEVERITIES: { value: Severity; label: string }[] = [
  { value: "Critical", label: "SECURITY_POSTURE.FINDING_LIST.SEVERITY_CRITICAL" },
  { value: "High", label: "SECURITY_POSTURE.FINDING_LIST.SEVERITY_HIGH" },
  { value: "Medium", label: "SECURITY_POSTURE.FINDING_LIST.SEVERITY_MEDIUM" },
  { value: "Low", label: "SECURITY_POSTURE.FINDING_LIST.SEVERITY_LOW" },
];

const fields = computed<SearchBarField[]>(() => [
  {
    id: "state",
    label: t("SECURITY_POSTURE.FINDINGS.STATE_FILTER"),
    filter: { options: STATES.map((s) => ({ value: s.id, label: t(s.label) })) },
  },
  {
    id: "severity",
    label: t("SECURITY_POSTURE.FINDINGS.FIELD_SEVERITY"),
    filter: { options: SEVERITIES.map((s) => ({ value: s.value, label: t(s.label) })), multiple: true },
  },
  {
    id: "category",
    label: t("SECURITY_POSTURE.FINDINGS.CATEGORY_FILTER"),
    filter: { options: CATEGORIES.map((c) => ({ value: c, label: CATEGORY_LABELS[c] ?? c })), multiple: true },
  },
  {
    id: "controlId",
    key: "control",
    label: t("SECURITY_POSTURE.FINDINGS.FIELD_CONTROL"),
    filter: true,
    placeholder: t("SECURITY_POSTURE.FINDINGS.FIELD_CONTROL_PLACEHOLDER"),
  },
]);

// The bar opens on "Open" when neither the blade options nor the blade URL name filters
const views = computed<SearchBarView[]>(() => [
  { id: "open", name: t("SECURITY_POSTURE.FINDINGS.STATE_OPEN"), values: { state: "Open" }, default: true },
  { id: "urgent", name: t("SECURITY_POSTURE.FINDINGS.VIEW_URGENT"), values: { state: "Open", severity: ["Critical", "High"] } },
  { id: "regressed", name: t("SECURITY_POSTURE.FINDINGS.STATE_REGRESSED"), values: { state: "Regressed" } },
  { id: "past-due", name: t("SECURITY_POSTURE.FINDINGS.STATE_PAST_DUE"), values: { state: "PastDue" } },
  { id: "accepted", name: t("SECURITY_POSTURE.FINDINGS.STATE_RISK_ACCEPTED"), values: { state: "RiskAccepted" } },
]);

type Options = { controlId?: string; category?: string; severity?: Severity; state?: string; pastDue?: boolean };
const { options, openBlade, activeChildParam, exposeToChildren } = useBlade<Options>();

const bar = ref<SearchBarState>({ search: "", values: {} });
const items = ref<Finding[]>([]);
const total = ref(0);
const loading = ref(false);

/** What other screens ask for: overview ({severity}, {state}, {pastDue}, {category}), compliance ({state: "All", controlId}) */
function valuesFrom(o: Options): Record<string, SearchBarValue> {
  const values: Record<string, SearchBarValue> = {};
  const requestedState = o.pastDue ? "PastDue" : (o.state ?? "Open");
  if (requestedState !== "All") values.state = requestedState;
  if (o.severity) values.severity = [o.severity];
  if (o.category) values.category = [o.category];
  if (o.controlId) values.controlId = o.controlId;
  return values;
}

const hasOptions = (o?: Options) => !!o && Object.values(o).some((v) => v !== undefined && v !== null && v !== "");

function list(v: SearchBarValue): string[] {
  if (Array.isArray(v)) return v.map(String);
  return typeof v === "string" && v ? [v] : [];
}
const state = computed(() => (typeof bar.value.values.state === "string" ? bar.value.values.state : undefined));

const stateLabel = computed(() => t(STATES.find((s) => s.id === state.value)?.label ?? "SECURITY_POSTURE.FINDINGS.STATE_ALL"));
const nothingOpen = computed(
  () => state.value === "Open" && !bar.value.search && Object.entries(bar.value.values).every(([id, v]) => id === "state" || !list(v).length),
);

/** back to the open findings, with no search */
function clearFilters() {
  bar.value = { search: "", values: { state: "Open" } };
}

function criteria(skip: number): FindingSearch {
  const v = bar.value.values;
  const c: FindingSearch = { skip, take: PAGE, keyword: bar.value.search.trim() || undefined };
  const controlId = list(v.controlId)[0]?.trim();
  if (controlId) c.controlId = controlId;
  const categories = list(v.category);
  if (categories.length) c.categories = categories;
  const severities = list(v.severity) as Severity[];
  if (severities.length) c.severities = severities;
  if (state.value === "Open") c.onlyOpen = true;
  else if (state.value === "PastDue") c.pastDue = true;
  else if (state.value) c.states = [state.value as FindingState];
  return c;
}

let request = 0;
async function reload() {
  const id = ++request;
  loading.value = true;
  try {
    const result = await api.findings(criteria(0));
    if (id !== request) return;
    items.value = result.results;
    total.value = result.totalCount;
  } catch (error) {
    if (id === request) notification.error(t("SECURITY_POSTURE.FINDINGS.LOAD_ERROR", { error: (error as Error).message }));
  } finally {
    if (id === request) loading.value = false;
  }
}

async function loadMore() {
  const id = request;
  const result = await api.findings(criteria(items.value.length));
  if (id === request) items.value = [...items.value, ...result.results];
}

// While it sets up, the bar restores the URL's filters or applies its default view, and the blade options write
// the state too: one load for all of that
let queued = false;
function queueReload() {
  if (queued) return;
  queued = true;
  queueMicrotask(() => {
    queued = false;
    reload();
  });
}

function dueLabel(days?: number): string | undefined {
  if (days === undefined) return undefined;
  if (days < 0) return t("SECURITY_POSTURE.OVERVIEW.DUE_DAYS", { days: -days });
  if (days === 0) return t("SECURITY_POSTURE.OVERVIEW.DUE_TODAY");
  return t("SECURITY_POSTURE.OVERVIEW.DUE_IN_DAYS", { days });
}

const rows = computed(() =>
  items.value.map((f) => {
    const days = daysUntil(f.dueDate);
    return {
      id: f.id,
      title: f.title,
      severity: f.severity,
      asset: `${f.assetName} · ${CATEGORY_LABELS[f.category] ?? f.category}`,
      due: f.isOpen ? dueLabel(days) : undefined,
      pastDue: f.isPastDue,
      regressed: f.state === "Regressed",
    };
  }),
);

function openFinding(id: string) {
  openBlade({ name: "SecurityPostureFinding", param: id });
}

const printing = ref(false);
/** the findings the screen shows (its filters), as a PDF for the team */
async function downloadReport() {
  printing.value = true;
  try {
    const { skip: _skip, take: _take, ...filter } = criteria(0);
    await printFindingsReport({ criteria: filter, scope: stateLabel.value });
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    printing.value = false;
  }
}

const toolbar = computed<IBladeToolbar[]>(() => [
  {
    id: "pdf",
    title: t("SECURITY_POSTURE.FINDINGS.DOWNLOAD_PDF"),
    icon: "lucide-file-down",
    loading: printing.value,
    disabled: printing.value || !total.value,
    clickHandler: downloadReport,
  },
]);

exposeToChildren({ reload });

watch(() => JSON.stringify([bar.value.search, bar.value.values]), queueReload);

watch(
  options,
  (o, previous) => {
    // Opened with filters: they win over the URL. Opened without any (menu, global search, page reload): the bar
    // takes the URL's filters or its default view. Reopened without any: back to the open findings.
    if (previous !== undefined && JSON.stringify(o ?? {}) === JSON.stringify(previous ?? {})) return;
    if (hasOptions(o)) bar.value = { search: "", values: valuesFrom(o ?? {}) };
    else if (previous !== undefined) bar.value = { search: "", values: { state: "Open" } };
  },
  { immediate: true },
);

onMounted(queueReload);

useRefreshOnReturn(reload);
</script>

<style lang="scss">
@use "../styles/shared";

.sp-findings-search {
  min-width: 0;
}
</style>
