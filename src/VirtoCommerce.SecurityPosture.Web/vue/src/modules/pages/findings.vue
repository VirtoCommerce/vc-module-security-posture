<template>
  <VcBlade
    title="Findings"
    :subtitle="`${total} ${stateLabel.toLowerCase()}`"
    :toolbar-items="toolbar"
    :loading="loading"
    width="50%"
  >
    <VcContainer>
      <div class="sp-page">
        <div
          class="sp-filters" data-tour="findings-states"
          role="toolbar"
          aria-label="Finding state"
        >
          <button
            v-for="s in STATES"
            :key="s.id"
            type="button"
            class="sp-chip"
            :class="{ 'sp-chip--active': state === s.id }"
            :aria-pressed="state === s.id"
            @click="setState(s.id)"
          >
            {{ s.label }}
          </button>
        </div>

        <div
          v-if="controlId"
          class="sp-filters"
        >
          <button
            type="button"
            class="sp-chip sp-chip--active"
            :aria-label="`Remove the filter by control ${controlId}`"
            @click="clearControl"
          >
            Control {{ controlId }}
            <VcIcon
              icon="lucide-x"
              size="xs"
            />
          </button>
        </div>

        <div
          class="sp-filters"
          role="toolbar"
          aria-label="Category"
        >
          <button
            type="button"
            class="sp-chip"
            :class="{ 'sp-chip--active': !category }"
            :aria-pressed="!category"
            @click="setCategory(undefined)"
          >
            All categories
          </button>
          <button
            v-for="c in CATEGORIES"
            :key="c"
            type="button"
            class="sp-chip"
            :class="{ 'sp-chip--active': category === c }"
            :aria-pressed="category === c"
            @click="setCategory(c)"
          >
            <VcIcon
              :icon="CATEGORY_ICONS[c]"
              size="xs"
            />
            {{ CATEGORY_LABELS[c] }}
          </button>
        </div>

        <div class="sp-filters sp-findings-toolbar" data-tour="findings-search">
          <VcInput
            v-model="keyword"
            class="sp-findings-toolbar__search"
            placeholder="Search title, control or asset"
            clearable
            @update:model-value="onKeyword"
          />
          <VcSelect
            v-model="severity"
            class="sp-findings-toolbar__severity"
            :options="SEVERITIES"
            option-value="value"
            option-label="label"
            placeholder="Any severity"
            clearable
            @update:model-value="reload"
          />
        </div>

        <section class="sp-panel" data-tour="findings-list">
          <FindingList
            v-if="rows.length"
            :items="rows"
            :active-id="activeChildParam"
            @open="openFinding"
          />
          <p
            v-else-if="!loading"
            class="sp-empty"
          >
            {{ state === "Open" ? "No open findings here. Nice." : "Nothing matches these filters." }}
          </p>
          <button
            v-if="items.length < total"
            type="button"
            class="sp-link"
            @click="loadMore"
          >
            Show {{ Math.min(PAGE, total - items.length) }} more
          </button>
        </section>
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
import { notification, useBlade, type IBladeToolbar } from "@vc-shell/framework";
import { VcBlade, VcContainer, VcIcon, VcInput, VcSelect } from "@vc-shell/framework/ui";
import { computed, ref, watch } from "vue";
import { api, type Finding, type FindingSearch, type FindingState, type Severity } from "../api";
import FindingList from "../components/FindingList.vue";
import { CATEGORIES, CATEGORY_ICONS, CATEGORY_LABELS, daysUntil } from "../format";

defineBlade({ url: "/security-findings", name: "SecurityPostureFindings", isWorkspace: true, permissions: ["security-posture:read"] });

const PAGE = 30;
const STATES = [
  { id: "Open", label: "Open" },
  { id: "Regressed", label: "Regressed" },
  { id: "PastDue", label: "Past due" },
  { id: "RiskAccepted", label: "Risk accepted" },
  { id: "Resolved", label: "Resolved" },
  { id: "All", label: "All" },
];
const SEVERITIES = [
  { value: "Critical", label: "Critical" },
  { value: "High", label: "High" },
  { value: "Medium", label: "Medium" },
  { value: "Low", label: "Low" },
];

const { options, openBlade, activeChildParam, exposeToChildren } = useBlade<{ controlId?: string; category?: string; severity?: Severity; state?: string; pastDue?: boolean }>();

const state = ref<string>("Open");
const controlId = ref<string>();
const category = ref<string>();
const severity = ref<Severity>();
const keyword = ref<string>("");
const items = ref<Finding[]>([]);
const total = ref(0);
const loading = ref(false);

function applyOptions() {
  const o = options.value ?? {};
  controlId.value = o.controlId;
  category.value = o.category;
  severity.value = o.severity;
  state.value = o.pastDue ? "PastDue" : o.state ?? "Open";
}

const stateLabel = computed(() => STATES.find((s) => s.id === state.value)?.label ?? "");

function criteria(skip: number): FindingSearch {
  const c: FindingSearch = { skip, take: PAGE, keyword: keyword.value || undefined, controlId: controlId.value };
  if (category.value) c.categories = [category.value];
  if (severity.value) c.severities = [severity.value];
  if (state.value === "Open") c.onlyOpen = true;
  else if (state.value === "PastDue") c.pastDue = true;
  else if (state.value !== "All") c.states = [state.value as FindingState];
  return c;
}

function clearControl() {
  controlId.value = undefined;
  reload();
}

async function reload() {
  loading.value = true;
  try {
    const result = await api.findings(criteria(0));
    items.value = result.results;
    total.value = result.totalCount;
  } catch (error) {
    notification.error(`Couldn't load findings: ${(error as Error).message}`);
  } finally {
    loading.value = false;
  }
}

async function loadMore() {
  const result = await api.findings(criteria(items.value.length));
  items.value = [...items.value, ...result.results];
}

let keywordTimer: number | undefined;
function onKeyword() {
  window.clearTimeout(keywordTimer);
  keywordTimer = window.setTimeout(reload, 300);
}

function setState(id: string) {
  state.value = id;
  reload();
}

function setCategory(id?: string) {
  category.value = id;
  reload();
}

const POINTS: Record<Severity, number> = { Critical: 10, High: 5, Medium: 2, Low: 1 };

const rows = computed(() =>
  items.value.map((f) => {
    const days = daysUntil(f.dueDate);
    return {
      id: f.id,
      title: f.title,
      severity: f.severity,
      asset: `${f.assetName} · ${CATEGORY_LABELS[f.category] ?? f.category}`,
      owner: f.ownerName,
      due: f.isOpen && days !== undefined ? (days < 0 ? `${-days} d` : `in ${days} d`) : undefined,
      pastDue: f.isPastDue,
      regressed: f.state === "Regressed",
      points: f.isOpen ? POINTS[f.severity] : undefined,
    };
  }),
);

function openFinding(id: string) {
  openBlade({ name: "SecurityPostureFinding", param: id });
}

const toolbar: IBladeToolbar[] = [{ id: "refresh", title: "Refresh", icon: "lucide-refresh-cw", clickHandler: reload }];

exposeToChildren({ reload });

watch(
  options,
  () => {
    applyOptions();
    reload();
  },
  { immediate: true },
);
</script>

<style lang="scss">
@use "../styles/shared";

.sp-findings-toolbar {
  &__search {
    flex: 1 1 240px;
    min-width: 0;
  }

  &__severity {
    flex: 0 1 200px;
    min-width: 160px;
  }
}
</style>
