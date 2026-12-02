<template>
  <VcBlade
    :title="t('SECURITY_POSTURE.GUARD.RULES_TITLE')"
    :subtitle="t('SECURITY_POSTURE.GUARD.RULES_SUBTITLE', { count: rules.length })"
    :toolbar-items="toolbar"
    :loading="loading"
    width="50%"
  >
    <VcContainer>
      <div class="sp-page">
        <p class="sp-note">{{ t("SECURITY_POSTURE.GUARD.RULES_NOTE") }}</p>
        <p
          v-if="!loading && !rules.length"
          class="sp-empty"
        >
          {{ t("SECURITY_POSTURE.GUARD.RULES_EMPTY") }}
        </p>
        <ul
          v-else
          class="sp-guard-rules"
        >
          <li
            v-for="r in rules"
            :key="r.id"
            class="sp-guard-rule"
          >
            <div class="sp-guard-rule__about">
              <b>{{ r.title }}</b>
              <span class="sp-note">{{ r.id }} · {{ operationLabel(r.on) }}<template v-if="r.packId"> · {{ r.packId }} {{ r.packVersion }}</template></span>
              <span
                v-if="r.description"
                class="sp-guard-rule__description"
                >{{ r.description }}</span
              >
            </div>
            <div
              class="sp-guard-matrix"
              role="list"
              :aria-label="t('SECURITY_POSTURE.GUARD.RULES_MATRIX_LABEL')"
            >
              <span
                v-for="i in [0, 1, 2, 3]"
                :key="i"
                role="listitem"
                class="sp-guard-matrix__cell"
                :class="[`sp-guard-matrix__cell--${ruleAction(r, i)}`, { 'sp-guard-matrix__cell--current': i === level }]"
              >
                <span class="sp-guard-matrix__level">{{ levelName(i) }}</span>
                <span class="sp-guard-matrix__action">{{ actionShort(ruleAction(r, i)) }}</span>
              </span>
            </div>
          </li>
        </ul>
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
import { notification, useBlade, type IBladeToolbar } from "@vc-shell/framework";
import { VcBlade, VcContainer } from "@vc-shell/framework/ui";
import { computed, onMounted, ref } from "vue";
import { api, guardLevelIndex, type GuardRule } from "../api";
import { actionShort, levelName, operationLabel, ruleAction } from "../guard-format";
import { t } from "../i18n";
import { useRefreshOnReturn } from "../refresh-on-return";

defineBlade({ url: "/security-guard-rules", name: "SecurityPostureGuardRules", permissions: ["security-posture:read"] });

const { options } = useBlade<{ level?: number }>();

const rules = ref<GuardRule[]>([]);
const loading = ref(false);
const currentLevel = ref<number>();
const level = computed(() => options.value?.level ?? currentLevel.value ?? 1);

async function load() {
  loading.value = true;
  try {
    const [list, status] = await Promise.all([api.guardRules(), options.value?.level === undefined ? api.guardStatus() : Promise.resolve(undefined)]);
    rules.value = list;
    if (status) currentLevel.value = guardLevelIndex(status.level);
  } catch (error) {
    notification.error(t("SECURITY_POSTURE.GUARD.RULES_LOAD_FAILED", { error: (error as Error).message }));
  } finally {
    loading.value = false;
  }
}

const toolbar = computed<IBladeToolbar[]>(() => [
]);

onMounted(load);

useRefreshOnReturn(load);
</script>

<style lang="scss">
@use "../styles/shared";

.sp-guard-rules {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
}

.sp-guard-rule {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 300px);
  gap: 12px;
  align-items: center;
  padding: 12px 0;
  border-bottom: 1px solid var(--border-default, #ebebeb);

  &__about {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
    font-size: 13px;
    overflow-wrap: anywhere;
  }

  &__description {
    color: var(--fg-2, #737373);
    font-size: 12px;
  }

  // phones and narrow blades: the matrix goes under the rule, full width
  @container (max-width: 560px) {
    grid-template-columns: minmax(0, 1fr);
  }
}

.sp-guard-matrix {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 4px;

  &__cell {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 1px;
    padding: 4px 2px;
    border-radius: 6px;
    border: 1px solid transparent;
    font-size: 12px;
    text-align: center;
    background: var(--bg-subtle, #fafafa);
    color: var(--fg-2, #737373);

    &--Block {
      background: var(--color-danger-50, #fff1f1);
      color: var(--color-danger-700, #b71414);
    }

    &--RequireApproval {
      background: var(--color-warning-50, #fef8ee);
      color: var(--color-warning-700, #b5751a);
    }

    &--Allow {
      background: var(--color-success-50, #ecf6f0);
      color: var(--color-success-700, #265b3b);
    }

    &--current {
      border-color: currentColor;
      font-weight: 700;
    }
  }

  &__level {
    font-size: 12px;
    opacity: 0.85;
    overflow-wrap: anywhere;
  }

  &__action {
    font-weight: 600;
  }

  @container (max-width: 340px) {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
</style>
