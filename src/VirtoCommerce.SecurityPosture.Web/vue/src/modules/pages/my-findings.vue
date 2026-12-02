<template>
  <VcBlade
    :title="t('SECURITY_POSTURE.MY_FINDINGS.TITLE')"
    :subtitle="subtitle"
    :loading="loading"
    width="50%"
  >
    <VcContainer>
      <div class="sp-page">
        <!-- What you own, most urgent first: past due, then by due date -->
        <section
          class="sp-panel"
          data-tour="my-findings"
        >
          <FindingList
            v-if="rows.length"
            :items="rows"
            :active-id="activeChildParam"
            @open="openFinding"
          />
          <div
            v-else-if="!loading"
            class="sp-empty"
          >
            <p>{{ t("SECURITY_POSTURE.MY_FINDINGS.EMPTY") }}</p>
            <button
              type="button"
              class="sp-link"
              @click="openAll"
            >
              {{ t("SECURITY_POSTURE.MY_FINDINGS.OPEN_ALL") }}
            </button>
          </div>
        </section>
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
import { notification, useBlade, useUser } from "@vc-shell/framework";
import { VcBlade, VcContainer } from "@vc-shell/framework/ui";
import { computed, onMounted, ref, watch } from "vue";
import { api, type Finding } from "../api";
import FindingList from "../components/FindingList.vue";
import { CATEGORY_LABELS, daysUntil } from "../format";
import { t } from "../i18n";
import { useRefreshOnReturn } from "../refresh-on-return";

defineBlade({ url: "/security-my-findings", name: "SecurityPostureMyFindings", isWorkspace: true, permissions: ["security-posture:read"] });

const { openBlade, activeChildParam, exposeToChildren } = useBlade();
const { user } = useUser();
const items = ref<Finding[]>([]);
const loading = ref(false);

const SEVERITY_ORDER: Record<string, number> = { Critical: 0, High: 1, Medium: 2, Low: 3 };
/** past due first, then the nearest due date, then severity */
const sorted = computed(() =>
  [...items.value].sort(
    (a, b) =>
      Number(b.isPastDue) - Number(a.isPastDue) ||
      (a.dueDate ?? "9999").localeCompare(b.dueDate ?? "9999") ||
      (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9),
  ),
);

function dueLabel(days?: number): string | undefined {
  if (days === undefined) return undefined;
  if (days < 0) return t("SECURITY_POSTURE.OVERVIEW.DUE_DAYS", { days: -days });
  if (days === 0) return t("SECURITY_POSTURE.OVERVIEW.DUE_TODAY");
  return t("SECURITY_POSTURE.OVERVIEW.DUE_IN_DAYS", { days });
}

// no owner column: they are all yours
const rows = computed(() =>
  sorted.value.map((f) => ({
    id: f.id,
    title: f.title,
    severity: f.severity,
    asset: `${f.assetName} · ${CATEGORY_LABELS[f.category] ?? f.category}`,
    due: dueLabel(daysUntil(f.dueDate)),
    pastDue: f.isPastDue,
    regressed: f.state === "Regressed",
  })),
);

const pastDue = computed(() => items.value.filter((f) => f.isPastDue).length);
const subtitle = computed(() =>
  pastDue.value
    ? t("SECURITY_POSTURE.MY_FINDINGS.SUBTITLE_LATE", { total: items.value.length, late: pastDue.value })
    : t("SECURITY_POSTURE.MY_FINDINGS.SUBTITLE", { total: items.value.length }),
);

async function load() {
  if (!user.value?.id) return;
  loading.value = true;
  try {
    items.value = (await api.findings({ onlyOpen: true, ownerId: user.value.id, take: 200 })).results;
  } catch (error) {
    notification.error(t("SECURITY_POSTURE.FINDINGS.LOAD_ERROR", { error: (error as Error).message }));
  } finally {
    loading.value = false;
  }
}

function openFinding(id: string) {
  openBlade({ name: "SecurityPostureFinding", param: id });
}

function openAll() {
  openBlade({ name: "SecurityPostureFindings", isWorkspace: true });
}

// the finding card calls reload after an assignment or a decision
exposeToChildren({ reload: load });
onMounted(load);
watch(() => user.value?.id, load);
useRefreshOnReturn(load);
</script>
