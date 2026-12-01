<template>
  <VcBlade
    :title="t('SECURITY_POSTURE.HISTORY.TITLE')"
    :subtitle="t('SECURITY_POSTURE.HISTORY.SUBTITLE', { total })"
    :toolbar-items="toolbar"
    :loading="loading"
    width="45%"
  >
    <VcContainer>
      <div class="sp-page">
        <VcBanner
          v-if="loadError"
          variant="danger"
          icon="lucide-circle-alert"
        >
          {{ t("SECURITY_POSTURE.HISTORY.LOAD_FAILED", { error: loadError }) }}
          <button
            type="button"
            class="sp-link"
            @click="load"
          >
            {{ t("SECURITY_POSTURE.HISTORY.TRY_AGAIN") }}
          </button>
        </VcBanner>
        <section
          v-if="compare"
          class="sp-panel"
        >
          <h3 class="sp-section-title">{{ t("SECURITY_POSTURE.HISTORY.SINCE_PREVIOUS") }}</h3>
          <p class="sp-note">
            {{ t("SECURITY_POSTURE.HISTORY.SCORE_FROM", { from: compare.from?.score ?? "—" }) }} <b>{{ compare.to.score }}</b> ({{ compare.scoreChange >= 0 ? "+" : "" }}{{ compare.scoreChange }})
          </p>
          <div
            v-if="compare.newlyFailing.length"
            class="sp-note"
          >
            <b class="sp-late">{{ t("SECURITY_POSTURE.HISTORY.STARTED_FAILING") }}</b>
            {{ compare.newlyFailing.map((r) => `${r.controlId} (${r.assetName})`).join(", ") }}
          </div>
          <div
            v-if="compare.newlyPassing.length"
            class="sp-note"
          >
            <b class="sp-good">{{ t("SECURITY_POSTURE.HISTORY.FIXED") }}</b> {{ compare.newlyPassing.map((r) => `${r.controlId} (${r.assetName})`).join(", ") }}
          </div>
          <p
            v-if="!compare.newlyFailing.length && !compare.newlyPassing.length"
            class="sp-note"
          >
            {{ t("SECURITY_POSTURE.HISTORY.NO_CHANGE") }}
          </p>
        </section>

        <section class="sp-panel">
          <div class="sp-scroll" data-tour="history">
            <table class="sp-table sp-table--stack">
              <thead>
                <tr>
                  <th>{{ t("SECURITY_POSTURE.HISTORY.COL_WHEN") }}</th>
                  <th>{{ t("SECURITY_POSTURE.HISTORY.COL_TRIGGER") }}</th>
                  <th class="num">{{ t("SECURITY_POSTURE.HISTORY.COL_SCORE") }}</th>
                  <th class="num">{{ t("SECURITY_POSTURE.HISTORY.COL_PASS_FAIL") }}</th>
                  <th>{{ t("SECURITY_POSTURE.HISTORY.COL_FINDINGS") }}</th>
                  <th>{{ t("SECURITY_POSTURE.HISTORY.COL_STATE") }}</th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="a in items"
                  :key="a.id"
                >
                  <td :data-label="t('SECURITY_POSTURE.HISTORY.COL_WHEN')">{{ formatDateTime(a.createdDate) }}</td>
                  <td :data-label="t('SECURITY_POSTURE.HISTORY.COL_TRIGGER')">
                    <span>{{ a.trigger }} <span class="sp-note">{{ t("SECURITY_POSTURE.HISTORY.BY", { user: a.createdBy }) }}</span></span>
                  </td>
                  <td
                    :data-label="t('SECURITY_POSTURE.HISTORY.COL_SCORE')"
                    class="num"
                  >
                    {{ a.state === "Skipped" ? "—" : a.score }}
                  </td>
                  <td
                    :data-label="t('SECURITY_POSTURE.HISTORY.COL_PASS_FAIL')"
                    class="num"
                  >
                    {{ a.passed }} / {{ a.failed }}
                  </td>
                  <td
                    :data-label="t('SECURITY_POSTURE.HISTORY.COL_FINDINGS')"
                    class="sp-note"
                  >
                    {{ t("SECURITY_POSTURE.HISTORY.FINDINGS_SUMMARY", { opened: a.openedFindings, resolved: a.resolvedFindings, regressed: a.regressedFindings }) }}
                  </td>
                  <td :data-label="t('SECURITY_POSTURE.HISTORY.COL_STATE')">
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
            {{ t("SECURITY_POSTURE.HISTORY.SHOW_MORE") }}
          </button>
        </section>
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
import { notification, useBlade, type IBladeToolbar } from "@vc-shell/framework";
import { VcBanner, VcBlade, VcContainer, VcStatus } from "@vc-shell/framework/ui";
import { computed, onMounted, ref } from "vue";
import { api, type Assessment } from "../api";
import { formatDateTime } from "../format";
import { t } from "../i18n";

defineBlade({ url: "/security-assessments", name: "SecurityPostureAssessments", permissions: ["security-posture:read"] });

const { closeSelf } = useBlade();
const items = ref<Assessment[]>([]);
const total = ref(0);
const loading = ref(false);
const compare = ref<Awaited<ReturnType<typeof api.compare>>>();

const loadError = ref<string>();

async function load() {
  loading.value = true;
  loadError.value = undefined;
  try {
    const result = await api.assessments(0, 25);
    items.value = result.results;
    total.value = result.totalCount;
    compare.value = await api.compare().catch(() => undefined);
  } catch (error) {
    loadError.value = (error as Error).message;
  } finally {
    loading.value = false;
  }
}

async function more() {
  const result = await api.assessments(items.value.length, 25);
  items.value = [...items.value, ...result.results];
}

const toolbar = computed<IBladeToolbar[]>(() => [
  { id: "refresh", title: t("SECURITY_POSTURE.HISTORY.REFRESH"), icon: "lucide-refresh-cw", clickHandler: load },
  { id: "close", title: t("SECURITY_POSTURE.HISTORY.CLOSE"), icon: "lucide-x", clickHandler: () => closeSelf() },
]);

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
