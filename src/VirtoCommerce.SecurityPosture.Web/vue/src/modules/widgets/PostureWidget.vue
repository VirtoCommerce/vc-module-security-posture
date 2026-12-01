<template>
  <DashboardWidgetCard
    header="Security posture"
    icon="lucide-shield-check"
    :loading="loading"
  >
    <template #content>
      <button
        v-if="summary"
        type="button"
        class="sp-widget"
        @click="open"
      >
        <ScoreRing
          :score="summary.score"
          :target="summary.target"
          :size="96"
        />
        <span class="sp-widget__facts">
          <span><b class="sp-widget__bad">{{ summary.openBySeverity.Critical ?? 0 }}</b> critical open</span>
          <span><b class="sp-widget__bad">{{ summary.regressed }}</b> regressed</span>
          <span><b>{{ summary.pendingChanges + summary.pendingRiskAcceptances }}</b> waiting for approval</span>
          <span class="sp-widget__link">Open Security posture →</span>
        </span>
      </button>
    </template>
  </DashboardWidgetCard>
</template>

<script setup lang="ts">
import { DashboardWidgetCard, useBlade } from "@vc-shell/framework";
import { onMounted, ref } from "vue";
import { api, type PostureSummary } from "../api";
import ScoreRing from "../components/ScoreRing.vue";

const { openBlade } = useBlade();
const summary = ref<PostureSummary>();
const loading = ref(false);

onMounted(async () => {
  loading.value = true;
  try {
    summary.value = await api.summary();
  } finally {
    loading.value = false;
  }
});

function open() {
  openBlade({ name: "SecurityPostureOverview", isWorkspace: true });
}
</script>

<style lang="scss">
[dir] .sp-widget {
  display: flex;
  gap: 16px;
  align-items: center;
  width: 100%;
  padding: 8px 4px;
  background: none;
  border: 0;
  cursor: pointer;
  text-align: start;
  font: inherit;
  color: inherit;

  &__facts {
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: 13px;
  }

  &__bad {
    color: var(--color-danger-600, #ed2020);
  }

  &__link {
    color: var(--fg-link, #319ed4);
    font-weight: 600;
  }
}
</style>
