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
        <p class="sp-note">{{ t("SECURITY_POSTURE.GUARD.RULES_NOTE_TABLE", { mode: modeName(mode) }) }}</p>

        <!-- Only the rules that need access; a search by title, ID or operation -->
        <div class="sp-grt-controls">
          <label class="sp-grt-toggle">
            <input
              v-model="onlyAccess"
              type="checkbox"
            />
            {{ t("SECURITY_POSTURE.GUARD.RULES_ONLY_ACCESS", { count: accessCount }) }}
          </label>
          <VcInput
            v-model="search"
            class="sp-grt-search"
            :placeholder="t('SECURITY_POSTURE.GUARD.RULES_SEARCH')"
            :aria-label="t('SECURITY_POSTURE.GUARD.RULES_SEARCH')"
            clearable
          />
        </div>

        <p
          v-if="!loading && !rules.length"
          class="sp-empty"
        >
          {{ t("SECURITY_POSTURE.GUARD.RULES_EMPTY") }}
        </p>
        <p
          v-else-if="!loading && !visibleRows.length"
          class="sp-empty"
        >
          {{ t("SECURITY_POSTURE.GUARD.RULES_NO_MATCH") }}
        </p>
        <div
          v-else-if="rules.length"
          class="sp-scroll"
        >
          <table
            class="sp-table sp-grt"
            :aria-label="t('SECURITY_POSTURE.GUARD.RULES_TABLE_LABEL')"
          >
            <thead>
              <tr>
                <th class="sp-grt__rule">{{ t("SECURITY_POSTURE.GUARD.COL_RULE") }}</th>
                <th class="sp-grt__protect">{{ t("SECURITY_POSTURE.GUARD.COL_PROTECT") }}</th>
                <th class="sp-grt__week num">{{ t("SECURITY_POSTURE.GUARD.COL_WEEK") }}</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="r in visibleRows"
                :key="r.id"
                class="sp-grt__row"
                :class="{ 'sp-grt__row--open': r.id === openId }"
                tabindex="0"
                @click="openRule(r.id)"
                @keydown.enter="openRule(r.id)"
              >
                <td class="sp-grt__rule">
                  <span class="sp-grt__about">
                    <b>{{ r.rule.title }}</b>
                    <span
                      v-if="r.rule.description"
                      class="sp-grt__desc"
                      >{{ r.rule.description }}</span
                    >
                    <span class="sp-note">{{ r.id }} · {{ operationLabel(r.rule.on) }}</span>
                  </span>
                </td>
                <td class="sp-grt__protect">
                  <span
                    class="sp-act"
                    :class="r.needsAccess ? 'sp-act--RequireApproval' : 'sp-act--Notify'"
                    >{{ r.needsAccess ? t("SECURITY_POSTURE.GUARD.PROTECT_ACCESS") : t("SECURITY_POSTURE.GUARD.PROTECT_NOTIFY") }}</span
                  >
                </td>
                <td class="sp-grt__week num">{{ r.week }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
// Security Guard rules: what each rule does in Protect (the change needs access, or it is only recorded) and how
// often it matched in the last 7 days. A row opens the rule in plain words.
import { notification, useBlade, type IBladeToolbar } from "@vc-shell/framework";
import { VcBlade, VcContainer, VcInput } from "@vc-shell/framework/ui";
import { computed, onMounted, ref } from "vue";
import { api, guardModeOf, type GuardRule, type GuardStatus } from "../api";
import { modeName, operationLabel, ruleKey, ruleNeedsAccess } from "../guard-format";
import { t } from "../i18n";
import { useRefreshOnReturn } from "../refresh-on-return";

defineBlade({ url: "/security-guard-rules", name: "SecurityPostureGuardRules", permissions: ["security-posture:read"] });

const { openBlade, activeChildParam } = useBlade();

/** a row opens the rule in plain words */
const openRule = (id: string) => openBlade({ name: "SecurityPostureGuardRule", param: id });
const openId = computed(() => (activeChildParam?.value ? ruleKey(String(activeChildParam.value)) : undefined));

const status = ref<GuardStatus>();
const loading = ref(false);
const search = ref<string | number | Date | null | undefined>("");
const onlyAccess = ref(false);

const rules = computed<GuardRule[]>(() => status.value?.rules ?? []);
const mode = computed(() => guardModeOf(status.value?.mode));

const weekByRule = computed(() => {
  const map = new Map<string, number>();
  for (const x of status.value?.lastWeekByRule ?? []) map.set(ruleKey(x.ruleId), (map.get(ruleKey(x.ruleId)) ?? 0) + x.count);
  return map;
});

const rows = computed(() =>
  rules.value.map((rule) => ({
    id: ruleKey(rule.id),
    rule,
    needsAccess: ruleNeedsAccess(rule),
    week: weekByRule.value.get(ruleKey(rule.id)) ?? 0,
  })),
);
const accessCount = computed(() => rows.value.filter((r) => r.needsAccess).length);
const searchText = computed(() =>
  String(search.value ?? "")
    .trim()
    .toLowerCase(),
);
const visibleRows = computed(() => {
  const text = searchText.value;
  return rows.value.filter(
    (r) =>
      (!onlyAccess.value || r.needsAccess) &&
      (!text || r.rule.title.toLowerCase().includes(text) || r.id.toLowerCase().includes(text) || operationLabel(r.rule.on).toLowerCase().includes(text)),
  );
});

async function load() {
  loading.value = true;
  try {
    status.value = await api.guardStatus();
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
@use "../styles/shared";
.sp-grt__row {
  cursor: pointer;

  &:hover td,
  &:focus-visible td {
    background: var(--neutrals-50, #f9fafb);
  }
}

.sp-grt__row--open td {
  background: var(--color-primary-50, #eef7fc);
}

.sp-grt__desc {
  font-size: 12px;
  line-height: 1.4;
  color: var(--neutrals-600, #4b5563);
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
}

.sp-grt-controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px 16px;

  .sp-grt-search {
    flex: 1 1 200px;
    min-width: 0;
  }
}

.sp-grt-toggle {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  min-height: 32px;
  font-size: 13px;
  color: var(--fg-1, #404040);
  cursor: pointer;
}

.sp-grt {
  th,
  td {
    vertical-align: middle;
  }

  &__about {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
    overflow-wrap: anywhere;
  }

  &__rule {
    min-width: 160px;
  }

  &__protect,
  &__week {
    width: 1%;
    white-space: nowrap;
  }

  // narrow blade or phone: the rule and what it does in Protect
  @container (max-width: 560px) {
    .sp-grt__week {
      display: none;
    }

    .sp-grt__rule {
      min-width: 0;
    }
  }
}
</style>
