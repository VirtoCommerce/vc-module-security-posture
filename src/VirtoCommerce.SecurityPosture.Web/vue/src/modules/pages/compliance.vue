<template>
  <VcBlade
    title="Compliance"
    subtitle="Coverage of frameworks and evidence for auditors"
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
          Requirement mappings are proposals. Have an assessor verify them before you hand coverage to an auditor as proof.
        </VcBanner>

        <div
          class="sp-filters"
          role="toolbar"
          aria-label="Framework"
        >
          <button
            v-for="f in coverage"
            :key="f.framework"
            type="button"
            class="sp-chip"
            :class="{ 'sp-chip--active': selected === f.framework }"
            @click="selected = f.framework"
          >
            {{ f.title }} · {{ f.passing }}/{{ f.requirements }}
          </button>
        </div>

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
              >Export evidence (last 90 days)</VcButton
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
            <span>Evidence pack ready · SHA-256 {{ justCreated.sha256.slice(0, 12) }}…</span>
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
            <span class="sp-coverage__item sp-coverage__item--good">{{ current.passing }} passing</span>
            <span class="sp-coverage__item sp-coverage__item--bad">{{ current.failing }} failing</span>
            <span class="sp-coverage__item">{{ current.accepted }} accepted</span>
          </div>
          <div class="sp-scroll">
            <table class="sp-table">
              <thead>
                <tr>
                  <th>Requirement</th>
                  <th>Status</th>
                  <th>Controls</th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="item in current.items"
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
            <h3>Evidence packs</h3>
            <span class="sp-note">Hash-chained: the same period gives the same hash.</span>
          </header>
          <p
            v-if="!packs.length"
            class="sp-empty"
          >
            No evidence pack yet.
          </p>
          <div
            v-for="p in packs"
            :key="p.id"
            class="sp-request"
          >
            <div class="sp-request__line">
              <b>{{ titleOf(p.framework) }}</b>
              <span class="sp-note">{{ formatDate(p.periodFrom) }} – {{ formatDate(p.periodTo) }}</span>
            </div>
            <span class="sp-note"
              >{{ p.controlCount }} controls, {{ p.findings }} findings, {{ p.exceptions }} accepted risks · SHA-256 {{ p.sha256.slice(0, 16) }}… · by
              {{ p.createdBy }}</span
            >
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
import { VcBanner, VcBlade, VcButton, VcContainer, VcIcon, VcStatus } from "@vc-shell/framework/ui";
import { computed, onMounted, ref } from "vue";
import { api, type EvidencePack, type FrameworkCoverage } from "../api";
import { formatDate } from "../format";

defineBlade({ url: "/security-compliance", name: "SecurityPostureCompliance", isWorkspace: true, permissions: ["security-posture:read"] });

const { openBlade } = useBlade();
const { hasAccess } = usePermissions();

const coverage = ref<FrameworkCoverage[]>([]);
const packs = ref<EvidencePack[]>([]);
const justCreated = ref<EvidencePack>();
const selected = ref<string>();
const loading = ref(false);
const creating = ref(false);

const canEvidence = computed(() => hasAccess("security-posture:evidence"));
const current = computed(() => coverage.value.find((f) => f.framework === selected.value));
const titleOf = (id: string) => coverage.value.find((f) => f.framework === id)?.title ?? id;

async function load() {
  loading.value = true;
  try {
    coverage.value = await api.coverage();
    selected.value ??= coverage.value.find((f) => f.framework.startsWith("pci"))?.framework ?? coverage.value[0]?.framework;
    if (canEvidence.value) packs.value = await api.evidence();
  } catch (error) {
    notification.error(`Couldn't load compliance: ${(error as Error).message}`);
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

const toolbar: IBladeToolbar[] = [{ id: "refresh", title: "Refresh", icon: "lucide-refresh-cw", clickHandler: load }];

onMounted(load);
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
