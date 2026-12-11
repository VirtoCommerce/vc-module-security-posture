<template>
  <DashboardWidgetCard
    :header="t('SECURITY_POSTURE.GUARD.TITLE')"
    icon="lucide-shield-alert"
    :loading="loading"
  >
    <template #content>
      <!-- one glance: what is happening now (large), the mode in force, then the last week's counts -->
      <button
        v-if="status"
        type="button"
        class="sp-kpi-widget sp-guard-widget"
        @click="situation.approvals ? openApprovals() : open()"
      >
        <span class="sp-guard-widget__mode">
          <span
            class="sp-guard-widget__chip"
            :class="`sp-guard-widget__chip--${mode}`"
            >{{ modeName(mode) }}</span
          >
        </span>
        <span
          class="sp-guard-widget__now"
          :class="`sp-guard-widget__now--${situation.tone}`"
        >
          <b v-if="situation.count !== undefined">{{ situation.count }}</b>
          {{ situation.text }}
        </span>

        <span
          class="sp-kpi-widget__stats"
          :title="t('SECURITY_POSTURE.WIDGET.GUARD_LAST_WEEK')"
        >
          <span>
            <b :class="{ 'sp-kpi-widget__bad': blocked }">{{ blocked }}</b>
            {{ t("SECURITY_POSTURE.WIDGET.GUARD_BLOCKED") }}
          </span>
          <span>
            <b>{{ status.lastWeek.RequireApproval ?? 0 }}</b>
            {{ t("SECURITY_POSTURE.WIDGET.GUARD_APPROVAL") }}
          </span>
          <span>
            <b>{{ status.lastWeek.Notify ?? 0 }}</b>
            {{ t("SECURITY_POSTURE.WIDGET.GUARD_RECORDED") }}
          </span>
        </span>
      </button>
    </template>
  </DashboardWidgetCard>
</template>

<script setup lang="ts">
import { DashboardWidgetCard, useBlade } from "@vc-shell/framework";
import { computed, onMounted, ref } from "vue";
import { api, guardModeOf, type GuardStatus } from "../api";
import { modeName } from "../guard-format";
import { t } from "../i18n";

const { openBlade } = useBlade();
const status = ref<GuardStatus>();
const loading = ref(false);

/** the mode in force: Off, Observe or Protect */
const mode = computed(() => guardModeOf(status.value?.mode));
const blocked = computed(() => status.value?.lastWeek.Block ?? 0);

/** the one thing to know now, most urgent first */
const situation = computed<{ tone: "danger" | "warn" | "ok"; text: string; count?: number; approvals?: boolean }>(() => {
  const s = status.value;
  if (!s) return { tone: "ok", text: "" };
  if (s.activeAccess.some((a) => a.emergency)) return { tone: "danger", text: t("SECURITY_POSTURE.WIDGET.GUARD_NOW_EMERGENCY") };
  // only other people's requests are something to decide; the user's own ones wait for someone else
  const toDecide = Math.max(0, s.pendingRequests - (s.pendingMine ?? 0));
  if (toDecide) return { tone: "warn", count: toDecide, text: t("SECURITY_POSTURE.WIDGET.GUARD_NOW_WAITING", {}, toDecide), approvals: true };
  if (mode.value === "Protect" && !s.operators.length) return { tone: "warn", text: t("SECURITY_POSTURE.WIDGET.GUARD_NOW_NO_OPERATORS") };
  if (mode.value === "Off") return { tone: "warn", text: t("SECURITY_POSTURE.WIDGET.GUARD_NOW_OFF") };
  if (mode.value === "Observe") return { tone: "warn", text: t("SECURITY_POSTURE.WIDGET.GUARD_NOW_OBSERVE") };
  if (s.activeAccess.length) return { tone: "ok", count: s.activeAccess.length, text: t("SECURITY_POSTURE.WIDGET.GUARD_NOW_ACCESS", {}, s.activeAccess.length) };
  return { tone: "ok", text: t("SECURITY_POSTURE.WIDGET.GUARD_NOW_QUIET") };
});

onMounted(async () => {
  loading.value = true;
  try {
    status.value = await api.guardStatus();
  } catch {
    // no Guard API on this server, or no access: the card stays empty
  } finally {
    loading.value = false;
  }
});

function open() {
  openBlade({ name: "SecurityPostureGuard", isWorkspace: true });
}

function openApprovals() {
  openBlade({ name: "SecurityPostureApprovals", isWorkspace: true });
}
</script>

<style lang="scss">
[dir] .sp-guard-widget,
.sp-guard-widget {
  gap: 8px;

  &__chip {
    display: inline-block;
    padding: 2px 10px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 600;
    color: var(--color-primary-700, #1f6a94);
    background: var(--color-primary-50, #eef7fc);

    &--Off {
      color: var(--neutrals-700, #374151);
      background: var(--neutrals-100, #f3f4f6);
    }

    &--Observe {
      color: var(--color-warning-700, #8a5a07);
      background: var(--color-warning-50, #fdf6e7);
    }
  }

  &__now {
    font-size: 16px;
    font-weight: 600;
    line-height: 1.3;
    color: var(--neutrals-900, #111827);

    b {
      font-size: 28px;
      font-weight: 700;
      font-variant-numeric: tabular-nums;
      margin-inline-end: 4px;
    }

    &--warn b {
      color: var(--color-warning-600, #c27c0e);
    }

    &--danger {
      color: var(--color-danger-600, #ed2020);
    }

    &--ok {
      color: var(--color-success-700, #2b6141);
    }
  }
}
</style>
