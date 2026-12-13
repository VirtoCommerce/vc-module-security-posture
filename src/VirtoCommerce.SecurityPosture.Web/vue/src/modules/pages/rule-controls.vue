<template>
  <VcBlade
    :title="t('SECURITY_POSTURE.RULES.TAB_CONTROLS')"
    :subtitle="subtitle"
    :toolbar-items="toolbar"
    :loading="loading"
    width="50%"
  >
    <VcContainer>
      <div class="sp-page">
        <VcSearchBar
          v-model="filter"
          :fields="fields"
          :placeholder="t('SECURITY_POSTURE.RULES.CONTROL_FILTER')"
          :result-count="filteredControls.length"
          :unfiltered-count="controls.length"
          :counts="counts"
        />
        <template v-if="!loading && !filteredControls.length">
          <EmptyState
            v-if="controls.length"
            icon="lucide-search-x"
            :title="t('SECURITY_POSTURE.RULES.NO_CONTROLS_MATCH')"
            :text="t('SECURITY_POSTURE.RULES.NO_CONTROLS_MATCH_TEXT')"
            :action-label="t('SECURITY_POSTURE.EMPTY.CLEAR_FILTERS')"
            action-icon="lucide-filter-x"
            @action="filter = { search: '', values: {} }"
          />
          <EmptyState
            v-else
            icon="lucide-list-checks"
            :title="t('SECURITY_POSTURE.RULES.NO_CONTROLS')"
            :text="t('SECURITY_POSTURE.RULES.NO_CONTROLS_TEXT')"
          />
        </template>
        <div
          v-else
          class="sp-scroll"
        >
          <table class="sp-table sp-table--stack">
            <thead>
              <tr>
                <th>{{ t("SECURITY_POSTURE.RULES.COL_CONTROL") }}</th>
                <th>{{ t("SECURITY_POSTURE.RULES.CATEGORY") }}</th>
                <th>{{ t("SECURITY_POSTURE.RULES.SEVERITY") }}</th>
                <th>{{ t("SECURITY_POSTURE.RULES.COL_FIX") }}</th>
                <th>{{ t("SECURITY_POSTURE.RULES.COL_FRAMEWORKS") }}</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="c in filteredControls"
                :key="c.id"
              >
                <td :data-label="t('SECURITY_POSTURE.RULES.COL_CONTROL')">
                  <span>
                    <b>{{ c.id }}</b
                    ><br />{{ c.title }}
                  </span>
                </td>
                <td :data-label="t('SECURITY_POSTURE.RULES.CATEGORY')">{{ CATEGORY_LABELS[c.category] ?? c.category }}</td>
                <td :data-label="t('SECURITY_POSTURE.RULES.SEVERITY')">
                  <VcStatus :variant="severityVariant(c.severity)">{{ severityLabel(c.severity) }}</VcStatus>
                </td>
                <td :data-label="t('SECURITY_POSTURE.RULES.COL_FIX')">{{ fixLabel(c.remediation.kind) }}</td>
                <td :data-label="t('SECURITY_POSTURE.RULES.COL_FRAMEWORKS')">
                  <span class="sp-tags">
                    <span
                      v-for="f in c.frameworks"
                      :key="`${f.framework} ${f.ref}`"
                      class="sp-tag"
                      >{{ f.framework }} {{ f.ref }}</span
                    >
                  </span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
import { notification, type IBladeToolbar } from "@vc-shell/framework";
import { VcBlade, VcContainer, VcSearchBar, VcStatus, type SearchBarField, type SearchBarState, type SearchBarValue } from "@vc-shell/framework/ui";
import { computed, onMounted, ref } from "vue";
import EmptyState from "../components/EmptyState.vue";
import { api, type Control } from "../api";
import { CATEGORIES, CATEGORY_LABELS } from "../format";
import { t } from "../i18n";
import { useRefreshOnReturn } from "../refresh-on-return";
import { fixLabel, SEVERITIES, severityLabel, severityVariant } from "../rule-options";

defineBlade({ url: "/security-rule-controls", name: "SecurityPostureRuleControls", permissions: ["security-posture:read"] });

const loading = ref(false);
const controls = ref<Control[]>([]);
const filter = ref<SearchBarState>({ search: "", values: {} });

const subtitle = computed(() => t("SECURITY_POSTURE.RULES.CONTROLS_SUBTITLE", { count: controls.value.length }));

/** The values present in the active controls, known ones first in their usual order. */
function present(values: string[], known: readonly string[]) {
  const set = new Set(values);
  return [...known.filter((k) => set.has(k)), ...[...set].filter((v) => !known.includes(v)).sort((a, b) => a.localeCompare(b))];
}

const fields = computed<SearchBarField[]>(() => [
  {
    id: "category",
    label: t("SECURITY_POSTURE.RULES.CATEGORY"),
    filter: {
      multiple: true,
      options: present(
        controls.value.map((c) => c.category),
        CATEGORIES,
      ).map((c) => ({ value: c, label: CATEGORY_LABELS[c] ?? c })),
    },
  },
  {
    id: "severity",
    label: t("SECURITY_POSTURE.RULES.SEVERITY"),
    filter: {
      multiple: true,
      options: present(
        controls.value.map((c) => c.severity?.toLowerCase()),
        SEVERITIES,
      ).map((s) => ({ value: s, label: severityLabel(s) })),
    },
  },
]);

/** A select value as a list: one value, several, or none */
function picked(value: SearchBarValue): string[] {
  if (value === undefined || value === null || value === "") return [];
  if (Array.isArray(value)) return value.map(String);
  if (typeof value === "string" || typeof value === "number") return [String(value)];
  return [];
}

/** "not" values of a select (`{ not: [...] }`), should a field allow them */
function excluded(value: SearchBarValue): string[] {
  return value && typeof value === "object" && "not" in (value as object) ? ((value as { not: unknown[] }).not ?? []).map(String) : [];
}

function matches(value: SearchBarValue, actual: string) {
  const any = picked(value);
  const not = excluded(value);
  return (!any.length || any.includes(actual)) && !not.includes(actual);
}

const searched = computed(() => {
  const words = filter.value.search.toLowerCase().split(/\s+/).filter(Boolean);
  return controls.value.filter((c) => {
    const text = `${c.id} ${c.title} ${c.category} ${CATEGORY_LABELS[c.category] ?? ""} ${c.packId}`.toLowerCase();
    return words.every((w) => text.includes(w));
  });
});

const filteredControls = computed(() =>
  searched.value.filter((c) => matches(filter.value.values.category, c.category) && matches(filter.value.values.severity, c.severity?.toLowerCase())),
);

const counts = computed(() => {
  const category: Record<string, number> = {};
  const severity: Record<string, number> = {};
  for (const c of searched.value) {
    category[c.category] = (category[c.category] ?? 0) + 1;
    const s = c.severity?.toLowerCase();
    severity[s] = (severity[s] ?? 0) + 1;
  }
  return { category, severity };
});

async function load() {
  loading.value = true;
  try {
    controls.value = await api.controls();
  } catch (error) {
    notification.error(t("SECURITY_POSTURE.RULES.LOAD_FAILED", { error: (error as Error).message }));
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
</style>
