<template>
  <DashboardWidgetCard
    :header="t('SECURITY_POSTURE.OVERVIEW.TITLE')"
    icon="lucide-shield-check"
    :loading="loading"
  >
    <template #content>
      <!-- KPI card: the score large, its change against last week right under it, the trend, then three counts -->
      <button
        v-if="summary"
        type="button"
        class="sp-kpi-widget"
        @click="open"
      >
        <!-- the card header already says Security posture; the label goes to screen readers only -->
        <span
          class="sp-kpi-widget__value"
          :aria-label="`${t('SECURITY_POSTURE.WIDGET.SCORE')}: ${summary.score}/100`"
        >
          <b :class="`sp-kpi-widget__score--${tone}`">{{ summary.score }}</b>
          <small>/100</small>
        </span>
        <span class="sp-kpi-widget__diff">
          <span
            class="sp-kpi-widget__delta"
            :class="deltaClass"
          >
            <template v-if="summary.scoreDelta">{{ summary.scoreDelta > 0 ? "▲" : "▼" }} {{ Math.abs(summary.scoreDelta) }}</template>
            <template v-else>0</template>
          </span>
          <span class="sp-kpi-widget__muted">{{ t("SECURITY_POSTURE.WIDGET.VS_LAST_WEEK") }} · {{ t("SECURITY_POSTURE.WIDGET.TARGET", { target: summary.target }) }}</span>
        </span>

        <svg
          v-if="trendPoints"
          class="sp-kpi-widget__trend"
          viewBox="0 0 200 22"
          preserveAspectRatio="none"
          aria-hidden="true"
        >
          <polyline
            :points="trendPoints"
            fill="none"
            vector-effect="non-scaling-stroke"
          />
        </svg>

        <span class="sp-kpi-widget__stats">
          <span>
            <b :class="{ 'sp-kpi-widget__bad': critical }">{{ critical }}</b>
            {{ t("SECURITY_POSTURE.WIDGET.CRITICAL_OPEN") }}
          </span>
          <span>
            <b :class="{ 'sp-kpi-widget__bad': summary.regressed }">{{ summary.regressed }}</b>
            {{ t("SECURITY_POSTURE.WIDGET.REGRESSED") }}
          </span>
          <span>
            <b>{{ waiting }}</b>
            {{ t("SECURITY_POSTURE.WIDGET.WAITING") }}
          </span>
        </span>
      </button>
    </template>
  </DashboardWidgetCard>
</template>

<script setup lang="ts">
import { DashboardWidgetCard, useBlade } from "@vc-shell/framework";
import { computed, onMounted, ref } from "vue";
import { api, type PostureSummary } from "../api";
import { scoreTone } from "../format";
import { t } from "../i18n";

const { openBlade } = useBlade();
const summary = ref<PostureSummary>();
const loading = ref(false);

const tone = computed(() => (summary.value ? scoreTone(summary.value.score, summary.value.target) : "warn"));
const critical = computed(() => summary.value?.openBySeverity.Critical ?? 0);
const guardWaiting = ref(0);
/** the same count as the Overview: changes, risk acceptances and Security Guard requests */
const waiting = computed(() => (summary.value ? summary.value.pendingChanges + summary.value.pendingRiskAcceptances + guardWaiting.value : 0));
const deltaClass = computed(() => {
  const d = summary.value?.scoreDelta ?? 0;
  if (d > 0) return "is-up";
  return d < 0 ? "is-down" : "is-flat";
});

/** the score over time, scaled to the full height so a small change is still visible */
const trendPoints = computed(() => {
  const list = summary.value?.trend ?? [];
  if (list.length < 2) return "";
  const scores = list.map((p) => p.score);
  const min = Math.min(...scores);
  const span = Math.max(1, Math.max(...scores) - min);
  const step = 200 / (list.length - 1);
  return scores.map((s, i) => `${(i * step).toFixed(1)},${(20 - ((s - min) / span) * 18).toFixed(1)}`).join(" ");
});

onMounted(async () => {
  loading.value = true;
  try {
    const [s, guard] = await Promise.all([api.summary(), api.guardStatus().catch(() => undefined)]);
    summary.value = s;
    // the user's own Guard requests wait for someone else; they aren't waiting for this user
    guardWaiting.value = Math.max(0, (guard?.pendingRequests ?? 0) - (guard?.pendingMine ?? 0));
  } finally {
    loading.value = false;
  }
});

function open() {
  openBlade({ name: "SecurityPostureOverview", isWorkspace: true });
}
</script>

<style lang="scss">
[dir] .sp-kpi-widget,
.sp-kpi-widget {
  display: flex;
  flex-direction: column;
  align-items: stretch;
  gap: 4px;
  width: 100%;
  padding: 4px 4px 8px;
  background: none;
  border: 0;
  cursor: pointer;
  text-align: start;
  font: inherit;
  color: inherit;

  &__label {
    font-size: 12px;
    color: var(--neutrals-500, #6b7280);
  }

  &__value {
    display: flex;
    align-items: baseline;
    gap: 4px;
    line-height: 1;

    b {
      font-size: 36px;
      font-weight: 700;
      font-variant-numeric: tabular-nums;
    }

    small {
      font-size: 14px;
      color: var(--neutrals-500, #6b7280);
    }
  }

  &__score--good {
    color: var(--color-success-600, #357a50);
  }

  &__score--warn {
    color: var(--color-warning-600, #c27c0e);
  }

  &__score--bad {
    color: var(--color-danger-600, #ed2020);
  }

  &__diff {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
    font-size: 12px;
  }

  &__delta {
    padding: 1px 8px;
    border-radius: 999px;
    font-weight: 600;
    font-variant-numeric: tabular-nums;

    &.is-up {
      color: var(--color-success-700, #2b6141);
      background: var(--color-success-50, #ecf7f0);
    }

    &.is-down {
      color: var(--color-danger-700, #b91c1c);
      background: var(--color-danger-50, #fdecec);
    }

    &.is-flat {
      color: var(--neutrals-600, #4b5563);
      background: var(--neutrals-100, #f3f4f6);
    }
  }

  &__muted {
    color: var(--neutrals-500, #6b7280);
  }

  // kept low: the card is three rows tall and the counts below must stay visible
  &__trend {
    width: 100%;
    height: 22px;
    margin: 2px 0 0;

    polyline {
      stroke: var(--primary-500, #3d7bd9);
      stroke-width: 2;
    }
  }

  &__stats {
    display: flex;
    flex-wrap: wrap;
    gap: 2px 12px;
    padding-top: 6px;
    border-top: 1px solid var(--neutrals-200, #e5e7eb);
    font-size: 12px;
    color: var(--neutrals-600, #4b5563);

    b {
      font-size: 14px;
      color: var(--neutrals-900, #111827);
    }
  }

  &__stats &__bad,
  &__bad {
    color: var(--color-danger-600, #ed2020);
  }
}
</style>
