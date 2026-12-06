<template>
  <VcBlade
    :title="rule?.title ?? ruleId"
    :subtitle="subtitle"
    :toolbar-items="toolbar"
    :loading="loading"
    width="40%"
  >
    <VcContainer>
      <div
        v-if="rule"
        class="sp-page sp-guard sp-gr"
      >
        <!-- What it does now, large: the one thing a person asks first -->
        <section
          class="sp-gr__now"
          :class="`sp-act--${now}`"
        >
          <span class="sp-gr__label">{{ t("SECURITY_POSTURE.GUARD.RULE_NOW", { mode: modeName(inForce) }) }}</span>
          <b class="sp-gr__action">{{ actionLabel(now) }}</b>
          <span class="sp-gr__means">{{ actionMeans(now) }}</span>
        </section>

        <section class="sp-panel">
          <dl class="sp-gr__about">
            <dt>{{ t("SECURITY_POSTURE.GUARD.RULE_WHEN") }}</dt>
            <!-- the blade title already says what the rule catches; here, on which operation it is checked -->
            <dd>{{ t("SECURITY_POSTURE.GUARD.RULE_CHECKED_ON", { operation: operationLabel(rule.on) }) }}</dd>
            <dt>{{ t("SECURITY_POSTURE.GUARD.RULE_WHY") }}</dt>
            <dd>{{ rule.description || t("SECURITY_POSTURE.GUARD.RULE_NO_DESCRIPTION") }}</dd>
            <dt>{{ t("SECURITY_POSTURE.GUARD.RULE_WEEK") }}</dt>
            <dd>{{ t("SECURITY_POSTURE.GUARD.RULE_WEEK_COUNT", { count: week }) }}</dd>
          </dl>
        </section>

        <!-- In each mode: what this rule would do; the column in force is marked -->
        <section class="sp-panel">
          <header class="sp-panel__header">
            <h3>{{ t("SECURITY_POSTURE.GUARD.RULE_BY_MODE") }}</h3>
          </header>
          <ul class="sp-gr__modes">
            <li
              v-for="m in modes"
              :key="m"
              :class="{ 'sp-gr__mode--force': m === inForce }"
            >
              <span class="sp-gr__mode-name">
                {{ modeName(m) }}
                <span
                  v-if="m === inForce"
                  class="sp-tag sp-tag--success"
                  >{{ t("SECURITY_POSTURE.GUARD.IN_FORCE") }}</span
                >
              </span>
              <span
                class="sp-act"
                :class="`sp-act--${actionAt(m)}`"
                >{{ actionShort(actionAt(m)) }}</span
              >
            </li>
          </ul>
          <p class="sp-note">{{ t("SECURITY_POSTURE.GUARD.RULE_LOCKDOWN_NOTE") }}</p>
          <button
            v-if="canManage"
            type="button"
            class="sp-link"
            @click="openCustom"
          >
            {{ t("SECURITY_POSTURE.GUARD.RULE_EDIT_CUSTOM") }}
          </button>
        </section>

        <!-- The last times it matched -->
        <section class="sp-panel">
          <header class="sp-panel__header">
            <h3>{{ t("SECURITY_POSTURE.GUARD.RULE_RECENT") }}</h3>
          </header>
          <ul
            v-if="events.length"
            class="sp-gr__events"
          >
            <li
              v-for="e in events"
              :key="e.id"
            >
              <VcStatus :variant="actionVariant(e.action)">{{ eventLabel(e) }}</VcStatus>
              <span class="sp-gr__event">
                <span>{{ e.summary ?? [operationLabel(e.operation), e.targetName ?? e.targetKey].filter(Boolean).join(": ") }}</span>
                <span class="sp-note">{{ e.actor ?? t("SECURITY_POSTURE.GUARD.ANONYMOUS") }} · <span :title="formatDateTime(e.createdDate)">{{ relative(e.createdDate) }}</span></span>
              </span>
            </li>
          </ul>
          <p
            v-else
            class="sp-empty"
          >
            {{ t("SECURITY_POSTURE.GUARD.RULE_NO_EVENTS") }}
          </p>
        </section>

        <p class="sp-note">{{ ruleId }}<template v-if="rule.packId"> · {{ rule.packId }} {{ rule.packVersion }}</template></p>
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
// One guard rule in plain words: what it does now, when it fires, why it matters, what it does in each mode and
// the last times it matched.
import { notification, useBlade, usePermissions, type IBladeToolbar } from "@vc-shell/framework";
import { VcBlade, VcContainer, VcStatus } from "@vc-shell/framework/ui";
import { computed, onMounted, ref } from "vue";
import { api, guardLevelIndex, type GuardAction, type GuardEvent, type GuardStatus } from "../api";
import { formatDateTime, relative } from "../format";
import { actionLabel, actionShort, actionVariant, CUSTOM_MODE, eventLabel, modeName, operationLabel, ruleAction, ruleKey } from "../guard-format";
import { t } from "../i18n";
import { useRefreshOnReturn } from "../refresh-on-return";

defineBlade({ url: "/security-guard-rule", name: "SecurityPostureGuardRule", permissions: ["security-posture:read"] });

const { param, openBlade } = useBlade();
const { hasAccess } = usePermissions();

const status = ref<GuardStatus>();
const events = ref<GuardEvent[]>([]);
const loading = ref(false);

const canManage = computed(() => hasAccess("security-posture:manage"));
const ruleId = computed(() => ruleKey(String(param.value ?? "")));
const rule = computed(() => status.value?.rules.find((r) => ruleKey(r.id) === ruleId.value));
const level = computed(() => guardLevelIndex(status.value?.level));
const customOn = computed(() => !!status.value?.customMode && level.value !== 3);
const inForce = computed(() => (customOn.value ? CUSTOM_MODE : level.value));
const modes = computed(() => (customOn.value ? [0, 1, 2, 3, CUSTOM_MODE] : [0, 1, 2, 3]));
const customAction = computed(() => status.value?.customActions?.find((x) => ruleKey(x.ruleId) === ruleId.value)?.action);

function actionAt(mode: number): GuardAction {
  if (!rule.value) return "Notify";
  return mode === CUSTOM_MODE ? (customAction.value ?? ruleAction(rule.value, 1)) : ruleAction(rule.value, mode);
}
const now = computed(() => actionAt(inForce.value));
const week = computed(() => (status.value?.lastWeekByRule ?? []).filter((x) => ruleKey(x.ruleId) === ruleId.value).reduce((sum, x) => sum + x.count, 0));

const MEANS: Record<GuardAction, string> = {
  Block: "SECURITY_POSTURE.GUARD.MEANS_BLOCK",
  RequireApproval: "SECURITY_POSTURE.GUARD.MEANS_APPROVAL",
  Notify: "SECURITY_POSTURE.GUARD.MEANS_RECORD",
  Allow: "SECURITY_POSTURE.GUARD.MEANS_ALLOW",
};
const actionMeans = (action: GuardAction) => t(MEANS[action]);

const subtitle = computed(() => (rule.value?.severity ? `${ruleId.value} · ${rule.value.severity}` : ruleId.value));

/** the custom rules editor, where this rule's action can be changed */
const openCustom = () => openBlade({ name: "SecurityPostureGuardMode", options: { mode: CUSTOM_MODE } });

async function load() {
  loading.value = true;
  try {
    const [s, e] = await Promise.all([api.guardStatus(), api.guardEvents({ keyword: ruleId.value, take: 5 }).catch(() => undefined)]);
    status.value = s;
    // the keyword also matches summaries; keep this rule's events only
    events.value = (e?.results ?? []).filter((x) => ruleKey(x.ruleId) === ruleId.value);
  } catch (error) {
    notification.error(t("SECURITY_POSTURE.GUARD.RULES_LOAD_FAILED", { error: (error as Error).message }));
  } finally {
    loading.value = false;
  }
}

const toolbar = computed<IBladeToolbar[]>(() => []);

onMounted(load);

useRefreshOnReturn(load);
</script>

<style lang="scss">
.sp-gr {
  &__now {
    display: flex;
    flex-direction: column;
    gap: 2px;
    padding: 14px 16px;
    border: 1px solid var(--neutrals-200, #e5e7eb);
    border-radius: 12px;
    background: var(--bg-surface, #fff);
  }

  &__label {
    font-size: 12px;
    color: var(--neutrals-600, #4b5563);
  }

  &__action {
    font-size: 20px;
    line-height: 1.25;
  }

  &__means {
    font-size: 13px;
    color: var(--neutrals-700, #374151);
  }

  &__about {
    display: grid;
    grid-template-columns: minmax(110px, max-content) 1fr;
    gap: 10px 16px;
    margin: 0;
    font-size: 13px;
    line-height: 1.5;

    dt {
      color: var(--neutrals-600, #4b5563);
    }

    dd {
      margin: 0;
      display: flex;
      flex-direction: column;
      gap: 2px;
    }

    @container (max-width: 420px) {
      grid-template-columns: 1fr;
      gap: 2px;

      dd {
        margin-bottom: 8px;
      }
    }
  }

  &__modes {
    display: flex;
    flex-direction: column;
    margin: 0;
    padding: 0;
    list-style: none;

    li {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 8px 10px;
      border-bottom: 1px solid var(--neutrals-100, #f3f4f6);
      font-size: 13px;
    }
  }

  &__mode--force {
    background: var(--color-primary-50, #eef7fc);
    border-radius: 8px;
  }

  &__mode-name {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  &__events {
    display: flex;
    flex-direction: column;
    gap: 10px;
    margin: 0;
    padding: 0;
    list-style: none;

    li {
      display: flex;
      align-items: flex-start;
      gap: 10px;
      font-size: 13px;
    }
  }

  &__event {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }
}
</style>
