<template>
  <VcBlade
    :title="t('SECURITY_POSTURE.COMPLIANCE.TITLE')"
    :subtitle="t('SECURITY_POSTURE.COMPLIANCE.SUBTITLE')"
    :toolbar-items="toolbar"
    :loading="loading"
    width="60%"
  >
    <VcContainer>
      <div class="sp-page">
        <VcBanner
          variant="warning"
          icon="lucide-triangle-alert"
        >
          {{ t("SECURITY_POSTURE.COMPLIANCE.MAPPINGS_WARNING") }}
        </VcBanner>

        <VcSearchBar
          v-model="bar"
          class="sp-compliance-search"
          :fields="fields"
          :counts="counts"
          :placeholder="t('SECURITY_POSTURE.COMPLIANCE.SEARCH_PLACEHOLDER')"
          :result-count="current ? rows.length : undefined"
          storage-key="sp-compliance"
        />

        <section
          v-if="current"
          class="sp-panel" data-tour="framework"
        >
          <header class="sp-panel__header">
            <h3>{{ current.title }}</h3>
            <VcButton
              v-if="canEvidence"
              icon="lucide-file-down"
              :loading="creating"
              @click="createEvidence"
              >{{ t("SECURITY_POSTURE.COMPLIANCE.EXPORT_EVIDENCE") }}</VcButton
            >
          </header>
          <div
            v-if="justCreated"
            class="sp-ready"
            role="status"
          >
            <VcIcon
              icon="lucide-circle-check"
              size="s"
            />
            <span>{{ t("SECURITY_POSTURE.COMPLIANCE.PACK_READY", { hash: justCreated.sha256.slice(0, 12) }) }}</span>
            <a
              class="sp-link"
              :href="api.evidenceUrl(justCreated.id, 'json')"
              >JSON</a
            >
            <a
              class="sp-link"
              :href="api.evidenceUrl(justCreated.id, 'oscal')"
              >OSCAL</a
            >
            <a
              class="sp-link"
              :href="api.evidenceUrl(justCreated.id, 'sarif')"
              >SARIF</a
            >
          </div>
          <div class="sp-coverage" data-tour="coverage">
            <span class="sp-coverage__item sp-coverage__item--good">{{ t("SECURITY_POSTURE.COMPLIANCE.PASSING", { count: current.passing }) }}</span>
            <span class="sp-coverage__item sp-coverage__item--bad">{{ t("SECURITY_POSTURE.COMPLIANCE.FAILING", { count: current.failing }) }}</span>
            <span class="sp-coverage__item">{{ t("SECURITY_POSTURE.COMPLIANCE.ACCEPTED", { count: current.accepted }) }}</span>
          </div>
          <div class="sp-scroll">
            <table class="sp-table">
              <thead>
                <tr>
                  <th>{{ t("SECURITY_POSTURE.COMPLIANCE.COL_REQUIREMENT") }}</th>
                  <th>{{ t("SECURITY_POSTURE.COMPLIANCE.COL_STATUS") }}</th>
                  <th>{{ t("SECURITY_POSTURE.COMPLIANCE.COL_CONTROLS") }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-if="!rows.length">
                  <td colspan="3">
                    <EmptyState
                      v-if="filtered"
                      icon="lucide-search-x"
                      :title="t('SECURITY_POSTURE.COMPLIANCE.NO_MATCH')"
                      :text="t('SECURITY_POSTURE.COMPLIANCE.NO_MATCH_TEXT')"
                      :action-label="t('SECURITY_POSTURE.EMPTY.CLEAR_FILTERS')"
                      action-icon="lucide-filter-x"
                      @action="clearFilters"
                    />
                    <EmptyState
                      v-else
                      icon="lucide-list-checks"
                      :title="t('SECURITY_POSTURE.COMPLIANCE.NO_REQUIREMENTS')"
                      :text="t('SECURITY_POSTURE.COMPLIANCE.NO_REQUIREMENTS_TEXT')"
                    />
                  </td>
                </tr>
                <tr
                  v-for="item in rows"
                  :key="item.ref"
                >
                  <td>{{ item.ref }}</td>
                  <td>
                    <VcStatus :variant="item.status === 'Passing' ? 'success' : item.status === 'Failing' ? 'danger' : 'primary'">{{ item.status }}</VcStatus>
                  </td>
                  <td>
                    <button
                      v-for="id in item.controlIds"
                      :key="id"
                      type="button"
                      class="sp-link sp-control-link"
                      @click="openControl(id)"
                    >
                      {{ id }}
                    </button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        <section class="sp-panel" data-tour="evidence">
          <header class="sp-panel__header">
            <h3>{{ t("SECURITY_POSTURE.COMPLIANCE.EVIDENCE_PACKS") }}</h3>
            <span class="sp-note">{{ t("SECURITY_POSTURE.COMPLIANCE.HASH_CHAINED") }}</span>
          </header>
          <EmptyState
            v-if="!packs.length"
            icon="lucide-file-archive"
            :title="t('SECURITY_POSTURE.COMPLIANCE.NO_PACKS')"
            :text="t('SECURITY_POSTURE.COMPLIANCE.NO_PACKS_TEXT')"
          />
          <div
            v-for="p in packs"
            :key="p.id"
            class="sp-request"
          >
            <div class="sp-request__line">
              <b>{{ titleOf(p.framework) }}</b>
              <span class="sp-note">{{ formatDate(p.periodFrom) }} – {{ formatDate(p.periodTo) }}</span>
            </div>
            <span class="sp-note">{{
              t("SECURITY_POSTURE.COMPLIANCE.PACK_SUMMARY", {
                controls: p.controlCount,
                findings: p.findings,
                exceptions: p.exceptions,
                hash: p.sha256.slice(0, 16),
                user: p.createdBy,
              })
            }}</span>
            <div class="sp-actions">
              <a
                class="sp-link"
                :href="api.evidenceUrl(p.id, 'json')"
                >JSON</a
              >
              <a
                class="sp-link"
                :href="api.evidenceUrl(p.id, 'oscal')"
                >OSCAL</a
              >
              <a
                class="sp-link"
                :href="api.evidenceUrl(p.id, 'sarif')"
                >SARIF</a
              >
            </div>
          </div>
        </section>
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
import { notification, useBlade, usePermissions, type IBladeToolbar } from "@vc-shell/framework";
import { VcBanner, VcBlade, VcButton, VcContainer, VcIcon, VcSearchBar, VcStatus, type SearchBarField, type SearchBarState } from "@vc-shell/framework/ui";
import { computed, onMounted, ref, watch } from "vue";
import EmptyState from "../components/EmptyState.vue";
import { api, type EvidencePack, type FrameworkCoverage, type RequirementCoverage } from "../api";
import { formatDate } from "../format";
import { t } from "../i18n";
import { useRefreshOnReturn } from "../refresh-on-return";

defineBlade({ url: "/security-compliance", name: "SecurityPostureCompliance", isWorkspace: true, permissions: ["security-posture:read"] });

const { openBlade } = useBlade();
const { hasAccess } = usePermissions();

const STATUSES: { value: RequirementCoverage["status"]; label: string }[] = [
  { value: "Passing", label: "SECURITY_POSTURE.COMPLIANCE.STATUS_PASSING" },
  { value: "Failing", label: "SECURITY_POSTURE.COMPLIANCE.STATUS_FAILING" },
  { value: "Accepted", label: "SECURITY_POSTURE.COMPLIANCE.STATUS_ACCEPTED" },
];

const coverage = ref<FrameworkCoverage[]>([]);
const packs = ref<EvidencePack[]>([]);
const justCreated = ref<EvidencePack>();
// framework: the one shown; status and the search filter its requirement rows here, no server call
const bar = ref<SearchBarState>({ search: "", values: {} });
const loading = ref(false);
const creating = ref(false);

const fields = computed<SearchBarField[]>(() => [
  {
    id: "framework",
    label: t("SECURITY_POSTURE.COMPLIANCE.FRAMEWORK"),
    filter: { options: coverage.value.map((f) => ({ value: f.framework, label: f.title })) },
  },
  {
    id: "status",
    label: t("SECURITY_POSTURE.COMPLIANCE.COL_STATUS"),
    filter: { options: STATUSES.map((s) => ({ value: s.value, label: t(s.label) })), multiple: true },
  },
]);

const defaultFramework = computed(() => coverage.value.find((f) => f.framework.startsWith("pci"))?.framework ?? coverage.value[0]?.framework);
const selected = computed(() => {
  const value = bar.value.values.framework;
  return typeof value === "string" && coverage.value.some((f) => f.framework === value) ? value : defaultFramework.value;
});

const canEvidence = computed(() => hasAccess("security-posture:evidence"));
const current = computed(() => coverage.value.find((f) => f.framework === selected.value));
const titleOf = (id: string) => coverage.value.find((f) => f.framework === id)?.title ?? id;

const rows = computed(() => {
  const status = bar.value.values.status;
  const statuses = Array.isArray(status) ? status.map(String) : [];
  const search = bar.value.search.trim().toLowerCase();
  return (current.value?.items ?? []).filter(
    (item) =>
      (!statuses.length || statuses.includes(item.status)) &&
      (!search || item.ref.toLowerCase().includes(search) || item.controlIds.some((id) => id.toLowerCase().includes(search))),
  );
});

const filtered = computed(() => {
  const status = bar.value.values.status;
  return !!bar.value.search.trim() || (Array.isArray(status) ? status.length > 0 : !!status);
});

/** the search and the status go; the framework stays */
function clearFilters() {
  bar.value = { search: "", values: selected.value ? { framework: selected.value } : {} };
}

const counts = computed(() => {
  const status: Record<string, number> = {};
  for (const item of current.value?.items ?? []) status[item.status] = (status[item.status] ?? 0) + 1;
  return { framework: Object.fromEntries(coverage.value.map((f) => [f.framework, f.requirements])), status };
});

// A framework is always shown: with none chosen (first visit, chip removed, a framework that is gone) the chip
// comes back on the default one
watch([defaultFramework, () => bar.value.values.framework], () => {
  if (defaultFramework.value && bar.value.values.framework !== selected.value) {
    bar.value = { search: bar.value.search, values: { ...bar.value.values, framework: selected.value } };
  }
});

async function load() {
  loading.value = true;
  try {
    coverage.value = await api.coverage();
    if (canEvidence.value) packs.value = await api.evidence();
  } catch (error) {
    notification.error(t("SECURITY_POSTURE.COMPLIANCE.LOAD_FAILED", { error: (error as Error).message }));
  } finally {
    loading.value = false;
  }
}

async function createEvidence() {
  if (!selected.value) return;
  creating.value = true;
  try {
    // the downloads appear next to the button, so nobody scrolls past the requirements to find them
    justCreated.value = await api.createEvidence(selected.value);
    packs.value = await api.evidence();
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    creating.value = false;
  }
}

function openControl(controlId: string) {
  openBlade({ name: "SecurityPostureFindings", isWorkspace: true, options: { state: "All", controlId } });
}

const toolbar = computed<IBladeToolbar[]>(() => [
]);

onMounted(load);

useRefreshOnReturn(load);
</script>

<style lang="scss">
@use "../styles/shared";

.sp-ready {
  display: flex;
  flex-wrap: wrap;
  gap: 6px 12px;
  align-items: center;
  padding: 10px 12px;
  border-radius: 10px;
  background: var(--color-success-50, #e4f4e2);
  color: var(--color-success-700, #316144);
  font-size: 13px;
}

.sp-coverage {
  display: flex;
  gap: 16px;
  flex-wrap: wrap;
  font-size: 13px;

  &__item {
    font-weight: 600;

    &--good {
      color: var(--color-success-600, #357a50);
    }

    &--bad {
      color: var(--color-danger-600, #ed2020);
    }
  }
}

[dir] .sp-control-link {
  white-space: nowrap;
  margin-inline-end: 8px;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 12px;
}

.sp-request {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 8px 0;
  border-bottom: 1px solid var(--border-default, #ebebeb);

  &:last-child {
    border-bottom: 0;
  }

  &__line {
    display: flex;
    gap: 8px;
    align-items: center;
    flex-wrap: wrap;
  }
}
</style>
