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
        <p class="sp-note">{{ t("SECURITY_POSTURE.GUARD.RULES_NOTE_TABLE") }}</p>

        <!-- Compare two modes; the table can keep only the rules where they differ -->
        <div class="sp-grt-controls">
          <div class="sp-grt-compare">
            <span>{{ t("SECURITY_POSTURE.GUARD.RULES_COMPARE") }}</span>
            <select
              v-model.number="cmpA"
              class="sp-grt-select"
              :aria-label="t('SECURITY_POSTURE.GUARD.RULES_COMPARE_A')"
            >
              <option
                v-for="m in columns"
                :key="m"
                :value="m"
              >
                {{ modeName(m) }}
              </option>
            </select>
            <span>{{ t("SECURITY_POSTURE.GUARD.RULES_WITH") }}</span>
            <select
              v-model.number="cmpB"
              class="sp-grt-select"
              :aria-label="t('SECURITY_POSTURE.GUARD.RULES_COMPARE_B')"
            >
              <option
                v-for="m in columns"
                :key="m"
                :value="m"
              >
                {{ modeName(m) }}
              </option>
            </select>
          </div>
          <label class="sp-grt-toggle">
            <input
              v-model="onlyDiff"
              type="checkbox"
            />
            {{ t("SECURITY_POSTURE.GUARD.RULES_ONLY_DIFF", { count: diffCount }) }}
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
          {{ onlyDiff && !searchText ? t("SECURITY_POSTURE.GUARD.RULES_NO_DIFF") : t("SECURITY_POSTURE.GUARD.RULES_NO_MATCH") }}
        </p>
        <div
          v-else-if="rules.length"
          class="sp-scroll"
        >
          <table
            class="sp-table sp-grt"
            :aria-label="t('SECURITY_POSTURE.GUARD.RULES_MATRIX_LABEL')"
          >
            <thead>
              <tr>
                <th class="sp-grt__rule">{{ t("SECURITY_POSTURE.GUARD.COL_RULE") }}</th>
                <th
                  v-for="m in columns"
                  :key="m"
                  :class="colClass(m)"
                  scope="col"
                >
                  <span class="sp-grt__head">
                    {{ modeName(m) }}
                    <span
                      v-if="m === inForce"
                      class="sp-grt__force"
                      >{{ t("SECURITY_POSTURE.GUARD.IN_FORCE") }}</span
                    >
                  </span>
                </th>
                <th class="sp-grt__week num">{{ t("SECURITY_POSTURE.GUARD.COL_WEEK") }}</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="r in visibleRows"
                :key="r.id"
                class="sp-grt__row"
                :class="{ 'sp-grt__row--diff': r.differs, 'sp-grt__row--open': r.id === openId }"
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
                <td
                  v-for="m in columns"
                  :key="m"
                  :class="[colClass(m), { 'sp-grt__cell--diff': r.differs && (m === cmpA || m === cmpB) }]"
                >
                  <span
                    class="sp-act"
                    :class="`sp-act--${r.actions[m]}`"
                    >{{ actionShort(r.actions[m]) }}</span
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
import { notification, useBlade, type IBladeToolbar } from "@vc-shell/framework";
import { VcBlade, VcContainer, VcInput } from "@vc-shell/framework/ui";
import { computed, onMounted, ref } from "vue";
import { api, guardLevelIndex, type GuardAction, type GuardRule, type GuardStatus } from "../api";
import { actionShort, CUSTOM_MODE, modeName, operationLabel, ruleAction, ruleKey } from "../guard-format";
import { t } from "../i18n";
import { useRefreshOnReturn } from "../refresh-on-return";

defineBlade({ url: "/security-guard-rules", name: "SecurityPostureGuardRules", permissions: ["security-posture:read"] });

/** compare: two modes (0..3, 4 = Custom) to compare when opened from the Guard screen's preview */
const { options, openBlade, activeChildParam } = useBlade<{ level?: number; compare?: number[] }>();

/** a row opens the rule in plain words */
const openRule = (id: string) => openBlade({ name: "SecurityPostureGuardRule", param: id });
const openId = computed(() => (activeChildParam?.value ? ruleKey(String(activeChildParam.value)) : undefined));

const status = ref<GuardStatus>();
const loading = ref(false);
const search = ref<string | number | Date | null | undefined>("");
const onlyDiff = ref(false);
const cmpA = ref<number>();
const cmpB = ref<number>();

const rules = computed<GuardRule[]>(() => status.value?.rules ?? []);
const level = computed(() => (status.value ? guardLevelIndex(status.value.level) : (options.value?.level ?? 1)));
const customOn = computed(() => !!status.value?.customMode && level.value !== 3);
/** the column in force: the level, or Custom */
const inForce = computed(() => (customOn.value ? CUSTOM_MODE : level.value));
const columns = computed(() => (customOn.value ? [0, 1, 2, 3, CUSTOM_MODE] : [0, 1, 2, 3]));

const customMap = computed(() => new Map((status.value?.customActions ?? []).map((x) => [ruleKey(x.ruleId), x.action])));
const weekByRule = computed(() => {
  const map = new Map<string, number>();
  for (const x of status.value?.lastWeekByRule ?? []) map.set(ruleKey(x.ruleId), (map.get(ruleKey(x.ruleId)) ?? 0) + x.count);
  return map;
});

function actionAt(rule: GuardRule, mode: number): GuardAction {
  return mode === CUSTOM_MODE ? (customMap.value.get(ruleKey(rule.id)) ?? ruleAction(rule, 1)) : ruleAction(rule, mode);
}

const a = computed(() => (cmpA.value !== undefined && columns.value.includes(cmpA.value) ? cmpA.value : inForce.value));
const b = computed(() => {
  if (cmpB.value !== undefined && columns.value.includes(cmpB.value)) return cmpB.value;
  // the next level up; from Lockdown the one below, from Custom Strict
  if (inForce.value === CUSTOM_MODE) return 2;
  return inForce.value === 3 ? 2 : inForce.value + 1;
});

const rows = computed(() =>
  rules.value.map((rule) => {
    const actions: Record<number, GuardAction> = {};
    for (const m of columns.value) actions[m] = actionAt(rule, m);
    return {
      id: ruleKey(rule.id),
      rule,
      actions,
      differs: actions[a.value] !== actions[b.value],
      week: weekByRule.value.get(ruleKey(rule.id)) ?? 0,
    };
  }),
);
const diffCount = computed(() => rows.value.filter((r) => r.differs).length);
const searchText = computed(() =>
  String(search.value ?? "")
    .trim()
    .toLowerCase(),
);
const visibleRows = computed(() => {
  const text = searchText.value;
  return rows.value.filter(
    (r) =>
      (!onlyDiff.value || r.differs) &&
      (!text || r.rule.title.toLowerCase().includes(text) || r.id.toLowerCase().includes(text) || operationLabel(r.rule.on).toLowerCase().includes(text)),
  );
});

function colClass(m: number) {
  return ["sp-grt__lvl", { "sp-grt__lvl--force": m === inForce.value, "sp-grt__lvl--cmp": m === a.value || m === b.value }];
}

async function load() {
  loading.value = true;
  try {
    status.value = await api.guardStatus();
    if (cmpA.value === undefined && cmpB.value === undefined) {
      const [first, second] = options.value?.compare ?? [];
      if (first !== undefined && second !== undefined && first !== second && columns.value.includes(first) && columns.value.includes(second)) {
        cmpA.value = first;
        cmpB.value = second;
      } else {
        cmpA.value = a.value;
        cmpB.value = b.value;
      }
    }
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

.sp-grt-compare {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px 8px;
  font-size: 13px;
  color: var(--fg-2, #737373);
}

[dir] .sp-grt-compare .sp-grt-select {
  min-height: 32px;
  padding: 4px 8px;
  border: 1px solid var(--border-default, #ebebeb);
  border-radius: 8px;
  background: var(--bg-surface, #fff);
  color: var(--fg-1, #404040);
  font: inherit;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;

  &:focus-visible {
    outline: 2px solid var(--color-primary-500, #319ed4);
    outline-offset: 1px;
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

  &__lvl {
    width: 1%;
    white-space: nowrap;
    text-align: center;
  }

  &__head {
    display: inline-flex;
    flex-direction: column;
    align-items: center;
    gap: 2px;
  }

  // the column in force: tinted from the header down
  &__lvl--force {
    background: var(--color-primary-50, #eef7fc);
  }

  th.sp-grt__lvl--force {
    color: var(--color-primary-700, #1f6a91);
    box-shadow: inset 0 3px 0 var(--color-primary-500, #319ed4);
  }

  &__force {
    font-size: 12px;
    font-weight: 700;
    color: var(--color-primary-600, #2a86b5);
  }

  // the two compared columns: their names underlined
  th.sp-grt__lvl--cmp {
    text-decoration: underline;
    text-underline-offset: 4px;
    color: var(--fg-strong, #171717);
  }

  // a cell where the compared modes differ: a ring and a bold label
  &__cell--diff .sp-act {
    box-shadow: 0 0 0 2px currentColor;
    font-weight: 800;
  }

  &__row--diff td:first-child {
    box-shadow: inset 3px 0 0 var(--color-warning-500, #f0ad4e);
    padding-inline-start: 10px;
  }

  &__week {
    width: 1%;
    white-space: nowrap;
  }

  // narrow blade or phone: the rule and the two compared modes only
  @container (max-width: 560px) {
    .sp-grt__lvl:not(.sp-grt__lvl--cmp),
    .sp-grt__week {
      display: none;
    }

    .sp-grt__rule {
      min-width: 0;
    }
  }
}
</style>
