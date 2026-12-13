<template>
  <VcBlade
    :title="t('SECURITY_POSTURE.HISTORY.TITLE')"
    :subtitle="t('SECURITY_POSTURE.HISTORY.SUBTITLE', { total })"
    :loading="loading"
    width="60%"
  >
    <VcBanner
      v-if="loadError"
      variant="danger"
      icon="lucide-circle-alert"
    >
      {{ t("SECURITY_POSTURE.HISTORY.LOAD_FAILED", { error: loadError }) }}
    </VcBanner>

    <!-- One plain grid: when, why, score, what changed. Scans that changed nothing are hidden unless asked for. -->
    <!-- the tour's anchor: VcDataTable doesn't pass data-* attributes to its root -->
    <div
      class="sp-history-anchor"
      data-tour="history"
    >
    <VcDataTable
      ref="gridEl"
      class="sp-history-grid"
      :show-all-columns="!narrow"
      :items="pageItems"
      data-key="id"
      :loading="loading"
      size="small"
      :resizable-columns="false"
      :column-switcher="false"
      :pull-to-refresh="false"
      :pagination="pagination"
      :total-count="visible.length"
      @pagination-click="page = $event"
    >
      <template #empty>
        <EmptyState
          v-if="rows.length"
          icon="lucide-search-x"
          :title="t('SECURITY_POSTURE.HISTORY.ALL_QUIET')"
          :text="t('SECURITY_POSTURE.HISTORY.ALL_QUIET_TEXT')"
          :action-label="t('SECURITY_POSTURE.EMPTY.CLEAR_FILTERS')"
          action-icon="lucide-filter-x"
          @action="showQuiet = true"
        />
        <EmptyState
          v-else
          icon="lucide-history"
          :title="t('SECURITY_POSTURE.HISTORY.NO_SCANS')"
          :text="t('SECURITY_POSTURE.HISTORY.NO_SCANS_TEXT')"
        />
      </template>
      <template #header>
        <label class="sp-history-grid__toggle">
          <input
            v-model="showQuiet"
            type="checkbox"
          />
          {{ t("SECURITY_POSTURE.HISTORY.SHOW_QUIET", { count: quietCount }) }}
        </label>
      </template>

      <VcColumn
        id="when"
        :title="t('SECURITY_POSTURE.HISTORY.COL_WHEN')"
        width="150px"
        always-visible
        mobile-role="title"
      >
        <!-- in a narrow blade the Why column is hidden; the reason is in the tooltip -->
        <template #body="{ data }"
          ><span
            class="sp-history-grid__when"
            :title="narrow ? [triggerLabel(data.scan.trigger), person(data.scan.createdBy)].filter(Boolean).join(' · ') : undefined"
            >{{ formatDateTime(data.scan.createdDate) }}</span
          ></template
        >
      </VcColumn>
      <VcColumn
        id="why"
        :title="t('SECURITY_POSTURE.HISTORY.COL_WHY')"
        mobile-role="field"
      >
        <template #body="{ data }">
          <span
            class="sp-history-grid__why"
            :title="[triggerLabel(data.scan.trigger), person(data.scan.createdBy)].filter(Boolean).join(' · ')"
          >
            {{ triggerLabel(data.scan.trigger) }}<span
              v-if="person(data.scan.createdBy)"
              class="sp-history-grid__by"
            >
              · {{ person(data.scan.createdBy) }}</span
            >
          </span>
        </template>
      </VcColumn>
      <VcColumn
        id="score"
        :title="t('SECURITY_POSTURE.HISTORY.COL_SCORE')"
        width="70px"
        always-visible
        align="end"
        mobile-role="field"
      >
        <template #body="{ data }">
          <span class="sp-history-grid__score">
            <template v-if="ranNothing(data.scan)">—</template>
            <template v-else>
              {{ data.scan.score }}
              <small
                v-if="data.delta"
                :class="data.delta > 0 ? 'sp-good' : 'sp-late'"
                >{{ data.delta > 0 ? "▲" : "▼" }}{{ Math.abs(data.delta) }}</small
              >
            </template>
          </span>
        </template>
      </VcColumn>
      <VcColumn
        id="changes"
        :title="t('SECURITY_POSTURE.HISTORY.COL_CHANGES')"
        width="120px"
        always-visible
        mobile-role="status"
      >
        <template #body="{ data }">
          <span class="sp-tags">
            <span
              v-if="problem(data.scan)"
              class="sp-tag sp-tag--warn"
              >{{ problem(data.scan) }}</span
            >
            <span
              v-if="data.scan.openedFindings"
              class="sp-tag sp-tag--danger"
              >{{ t("SECURITY_POSTURE.HISTORY.OPENED", { count: data.scan.openedFindings }) }}</span
            >
            <span
              v-if="data.scan.regressedFindings"
              class="sp-tag sp-tag--warn"
              >{{ t("SECURITY_POSTURE.HISTORY.REGRESSED", { count: data.scan.regressedFindings }) }}</span
            >
            <span
              v-if="data.scan.resolvedFindings"
              class="sp-tag sp-tag--success"
              >{{ t("SECURITY_POSTURE.HISTORY.RESOLVED", { count: data.scan.resolvedFindings }) }}</span
            >
            <span
              v-if="!changed(data) && !problem(data.scan)"
              class="sp-history-grid__none"
              >—</span
            >
          </span>
        </template>
      </VcColumn>
    </VcDataTable>
    </div>
  </VcBlade>
</template>

<script setup lang="ts">
import { VcBanner, VcBlade, VcColumn, VcDataTable } from "@vc-shell/framework/ui";
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import EmptyState from "../components/EmptyState.vue";
import { api, type Assessment } from "../api";
import { formatDateTime } from "../format";
import { t } from "../i18n";
import { useRefreshOnReturn } from "../refresh-on-return";

defineBlade({ url: "/security-assessments", name: "SecurityPostureAssessments", permissions: ["security-posture:read"] });

/** a scan and its score change against the next older scan that ran checks */
interface Row {
  id: string;
  scan: Assessment;
  delta: number;
}

/** the latest scans are read at once so the grid can hide those that changed nothing */
const LOAD = 500;
const PAGE_SIZE = 20;
const items = ref<Assessment[]>([]);
const total = ref(0);
const loading = ref(false);
const loadError = ref<string>();
const showQuiet = ref(false);
const page = ref(1);

const checksRan = (a: Assessment) => a.passed + a.failed;
const ranNothing = (a: Assessment) => a.state !== "Running" && a.state !== "Queued" && checksRan(a) === 0;

/** only a scan that went wrong says anything about its state */
function problem(a: Assessment) {
  switch (a.state) {
    case "Failed":
    case "Cancelled":
      return t("SECURITY_POSTURE.HISTORY.STATE_FAILED");
    case "Running":
    case "Queued":
      return t("SECURITY_POSTURE.HISTORY.STATE_RUNNING");
    case "CompletedWithErrors":
      return t("SECURITY_POSTURE.HISTORY.STATE_PARTIAL");
    default:
      return "";
  }
}

const rows = computed<Row[]>(() =>
  items.value.map((scan, i) => {
    const previous = items.value.slice(i + 1).find((x) => !ranNothing(x));
    return { id: scan.id, scan, delta: previous && !ranNothing(scan) ? scan.score - previous.score : 0 };
  }),
);

const changed = (r: Row) => !!(r.delta || r.scan.openedFindings || r.scan.resolvedFindings || r.scan.regressedFindings);
const worthShowing = (r: Row) => changed(r) || !!problem(r.scan);
const visible = computed(() => (showQuiet.value ? rows.value : rows.value.filter(worthShowing)));
const quietCount = computed(() => rows.value.length - rows.value.filter(worthShowing).length);
const pageItems = computed(() => visible.value.slice((page.value - 1) * PAGE_SIZE, page.value * PAGE_SIZE));
const pagination = computed(() => {
  const pages = Math.max(1, Math.ceil(visible.value.length / PAGE_SIZE));
  return pages > 1 ? { currentPage: page.value, pages, pageSize: PAGE_SIZE } : undefined;
});
watch(showQuiet, () => (page.value = 1));

const TRIGGERS: Record<string, string> = {
  manual: "TRIGGER_MANUAL",
  schedule: "TRIGGER_SCHEDULE",
  startup: "TRIGGER_STARTUP",
  change: "TRIGGER_CHANGE",
  agent: "TRIGGER_AGENT",
  emulator: "TRIGGER_EMULATOR",
  "rule-pack": "TRIGGER_RULE_PACK",
};
const triggerLabel = (trigger: string) => (TRIGGERS[trigger] ? t(`SECURITY_POSTURE.HISTORY.${TRIGGERS[trigger]}`) : trigger);
/** a person's name; background jobs and unknown accounts stay unsigned */
const person = (user?: string) => (!user || user === "unknown" || user.startsWith("system:") ? "" : user);

async function load() {
  loading.value = true;
  loadError.value = undefined;
  try {
    // the API returns at most 100 a call
    const all: Assessment[] = [];
    let count = 0;
    do {
      const result = await api.assessments(all.length, 100);
      all.push(...result.results);
      count = result.totalCount;
      if (!result.results.length) break;
    } while (all.length < Math.min(count, LOAD));
    items.value = all;
    total.value = count;
  } catch (error) {
    loadError.value = (error as Error).message;
  } finally {
    loading.value = false;
  }
}

onMounted(load);
useRefreshOnReturn(load);

// beside the Overview the blade is about 400 px: four columns don't fit, so Why goes to the date's tooltip
const gridEl = ref<{ $el?: Element }>();
const narrow = ref(false);
let observer: ResizeObserver | undefined;
onMounted(() => {
  const el = gridEl.value?.$el;
  if (!(el instanceof Element)) return;
  observer = new ResizeObserver(([entry]) => (narrow.value = entry.contentRect.width < 560));
  observer.observe(el);
});
onBeforeUnmount(() => observer?.disconnect());
</script>

<style lang="scss">

@use "../styles/shared";

// a real box (the tour measures it) that still lets the table fill the blade
.sp-history-anchor {
  display: flex;
  flex-direction: column;
  flex: 1 1 auto;
  width: 100%;
  min-width: 0;
  min-height: 0;
}

.sp-late {
  color: var(--color-danger-600, #ed2020);
}

.sp-good {
  color: var(--color-success-600, #357a50);
}

.sp-history-grid {
  &__toggle {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 8px 12px;
    font-size: 13px;
    color: var(--neutrals-600, #4b5563);
    cursor: pointer;
  }

  &__when {
    white-space: nowrap;
  }

  &__why {
    display: block;
    min-width: 0;
    overflow: hidden;
    white-space: nowrap;
    text-overflow: ellipsis;
  }

  &__by {
    color: var(--neutrals-500, #6b7280);
  }

  &__score {
    font-weight: 600;
    font-variant-numeric: tabular-nums;
    white-space: nowrap;

    small {
      margin-inline-start: 4px;
      font-size: 12px;
    }
  }

  &__none {
    color: var(--neutrals-400, #9ca3af);
  }
}
</style>
