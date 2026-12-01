<template>
  <VcBlade
    title="Assessment history"
    :subtitle="`${total} assessments`"
    :toolbar-items="toolbar"
    :loading="loading"
    width="45%"
  >
    <VcContainer>
      <div class="sp-page">
        <section
          v-if="compare"
          class="sp-panel"
        >
          <h3 class="sp-section-title">Since the previous assessment</h3>
          <p class="sp-note">
            Score {{ compare.from?.score ?? "—" }} → <b>{{ compare.to.score }}</b> ({{ compare.scoreChange >= 0 ? "+" : "" }}{{ compare.scoreChange }})
          </p>
          <div
            v-if="compare.newlyFailing.length"
            class="sp-note"
          >
            <b class="sp-late">Started failing:</b>
            {{ compare.newlyFailing.map((r) => `${r.controlId} (${r.assetName})`).join(", ") }}
          </div>
          <div
            v-if="compare.newlyPassing.length"
            class="sp-note"
          >
            <b class="sp-good">Fixed:</b> {{ compare.newlyPassing.map((r) => `${r.controlId} (${r.assetName})`).join(", ") }}
          </div>
          <p
            v-if="!compare.newlyFailing.length && !compare.newlyPassing.length"
            class="sp-note"
          >
            No control changed outcome.
          </p>
        </section>

        <section class="sp-panel">
          <div class="sp-scroll">
            <table class="sp-table">
              <thead>
                <tr>
                  <th>When</th>
                  <th>Trigger</th>
                  <th class="num">Score</th>
                  <th class="num">Pass / fail</th>
                  <th>Findings</th>
                  <th>State</th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="a in items"
                  :key="a.id"
                >
                  <td>{{ formatDateTime(a.createdDate) }}</td>
                  <td>{{ a.trigger }}<br /><span class="sp-note">{{ a.createdBy }}</span></td>
                  <td class="num">{{ a.state === "Skipped" ? "—" : a.score }}</td>
                  <td class="num">{{ a.passed }} / {{ a.failed }}</td>
                  <td class="sp-note">+{{ a.openedFindings }} opened · {{ a.resolvedFindings }} resolved · {{ a.regressedFindings }} regressed</td>
                  <td>
                    <VcStatus :variant="a.state === 'Completed' ? 'success' : a.state === 'Skipped' ? 'info-dark' : 'warning'">{{ a.state }}</VcStatus>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <button
            v-if="items.length < total"
            type="button"
            class="sp-link"
            @click="more"
          >
            Show more
          </button>
        </section>
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
import { notification, useBlade, type IBladeToolbar } from "@vc-shell/framework";
import { VcBlade, VcContainer, VcStatus } from "@vc-shell/framework/ui";
import { onMounted, ref } from "vue";
import { api, type Assessment } from "../api";
import { formatDateTime } from "../format";

defineBlade({ url: "/security-assessments", name: "SecurityPostureAssessments", permissions: ["security-posture:read"] });

const { closeSelf } = useBlade();
const items = ref<Assessment[]>([]);
const total = ref(0);
const loading = ref(false);
const compare = ref<Awaited<ReturnType<typeof api.compare>>>();

async function load() {
  loading.value = true;
  try {
    const result = await api.assessments(0, 25);
    items.value = result.results;
    total.value = result.totalCount;
    compare.value = await api.compare().catch(() => undefined);
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    loading.value = false;
  }
}

async function more() {
  const result = await api.assessments(items.value.length, 25);
  items.value = [...items.value, ...result.results];
}

const toolbar: IBladeToolbar[] = [
  { id: "refresh", title: "Refresh", icon: "lucide-refresh-cw", clickHandler: load },
  { id: "close", title: "Close", icon: "lucide-x", clickHandler: () => closeSelf() },
];

onMounted(load);
</script>

<style lang="scss">
@use "../styles/shared";

.sp-late {
  color: var(--color-danger-600, #ed2020);
}

.sp-good {
  color: var(--color-success-600, #357a50);
}
</style>
