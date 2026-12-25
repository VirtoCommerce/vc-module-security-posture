<template>
  <VcBlade
    :title="t('SECURITY_POSTURE.FINDING.HISTORY')"
    :subtitle="details?.finding.title"
    :loading="loading"
    width="50%"
  >
    <VcBanner
      v-if="loadError"
      variant="danger"
      icon="lucide-circle-alert"
    >
      {{ t("SECURITY_POSTURE.FINDING.LOAD_ERROR", { error: loadError }) }}
    </VcBanner>

    <!-- Everything that happened to the finding, newest first -->
    <VcDataTable
      class="sp-finding-history"
      :items="events"
      data-key="id"
      :loading="loading"
      size="small"
      :resizable-columns="false"
      :column-switcher="false"
      :pull-to-refresh="false"
    >
      <template #empty>
        <EmptyState
          icon="lucide-history"
          :title="t('SECURITY_POSTURE.FINDING.NO_EVENTS')"
          :text="t('SECURITY_POSTURE.FINDING.NO_EVENTS_TEXT')"
        />
      </template>
      <VcColumn
        id="when"
        :title="t('SECURITY_POSTURE.FINDING.COL_WHEN')"
        width="160px"
        mobile-role="title"
      >
        <template #body="{ data }">{{ formatDateTime(data.createdDate) }}</template>
      </VcColumn>
      <VcColumn
        id="what"
        :title="t('SECURITY_POSTURE.FINDING.COL_WHAT')"
        width="60%"
        mobile-role="field"
      >
        <template #body="{ data }">
          <span class="sp-finding-history__what">
            <span
              class="sp-finding-history__dot"
              :class="`sp-finding-history__dot--${eventTone(data) || 'plain'}`"
              aria-hidden="true"
            ></span>
            <span>
              {{ eventLabel(data.type) }}
              <span
                v-if="data.comment"
                class="sp-finding-history__comment"
                >{{ data.comment }}</span
              >
            </span>
          </span>
        </template>
      </VcColumn>
      <VcColumn
        id="who"
        :title="t('SECURITY_POSTURE.FINDING.COL_WHO')"
        width="40%"
        mobile-role="field"
      >
        <template #body="{ data }">
          {{ data.actor }}<span
            v-if="data.client"
            class="sp-finding-history__comment"
          >
            · {{ data.client }}</span
          >
        </template>
      </VcColumn>
    </VcDataTable>
  </VcBlade>
</template>

<script setup lang="ts">
import { useBlade } from "@vc-shell/framework";
import { VcBanner, VcBlade, VcColumn, VcDataTable } from "@vc-shell/framework/ui";
import { computed, onMounted, ref, watch } from "vue";
import EmptyState from "../components/EmptyState.vue";
import { api, type FindingDetails } from "../api";
import { eventLabel, eventTone } from "../finding-events";
import { formatDateTime } from "../format";
import { t } from "../i18n";
import { useRefreshOnReturn } from "../refresh-on-return";

defineBlade({ url: "/security-finding-history", name: "SecurityPostureFindingHistory", permissions: ["security-posture:read"] });

const { param } = useBlade();
const details = ref<FindingDetails>();
const loading = ref(false);
const loadError = ref<string>();

const events = computed(() => [...(details.value?.events ?? [])].sort((a, b) => b.createdDate.localeCompare(a.createdDate)));

async function load() {
  if (!param.value) return;
  loading.value = true;
  loadError.value = undefined;
  try {
    details.value = await api.finding(param.value as string);
  } catch (error) {
    loadError.value = (error as Error).message;
  } finally {
    loading.value = false;
  }
}

onMounted(load);
watch(param, load);
useRefreshOnReturn(load);
</script>

<style lang="scss">
.sp-finding-history {
  &__what {
    display: inline-flex;
    align-items: baseline;
    gap: 8px;
  }

  &__dot {
    flex: none;
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--neutrals-400, #9ca3af);

    &--bad {
      background: var(--color-danger-500, #ef4444);
    }

    &--good {
      background: var(--color-success-500, #22a06b);
    }

    &--agent {
      background: var(--color-primary-500, #3d7bd9);
    }
  }

  &__comment {
    color: var(--neutrals-500, #6b7280);
  }
}
</style>
