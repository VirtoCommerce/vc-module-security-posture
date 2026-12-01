<template>
  <VcBlade
    :title="t('SECURITY_POSTURE.RULES.TITLE')"
    :subtitle="subtitle"
    :toolbar-items="toolbar"
    :loading="loading"
    width="70%"
  >
    <VcContainer>
      <div class="sp-page">
        <!-- Updates: staged versions with their dry-run diff, and the active packs. Sources, controls and the
             custom rule editor open from the blade's widgets. -->
        <p
          v-if="!staged.length"
          class="sp-empty"
        >
          {{ t("SECURITY_POSTURE.RULES.NO_UPDATES") }}
        </p>
        <article
          v-for="v in staged"
          :key="v.id"
          class="sp-card"
        >
          <h4>{{ v.title }} {{ v.version }}</h4>
          <p>
            {{ t("SECURITY_POSTURE.RULES.FROM_SOURCE", { source: v.sourceName }) }}<template v-if="v.diff?.previousVersion"> · {{ t("SECURITY_POSTURE.RULES.REPLACES", { version: v.diff.previousVersion }) }}</template> · {{ t("SECURITY_POSTURE.RULES.CONTROL_COUNT", { count: v.controlCount }) }} ·
            {{ relative(v.createdDate) }}
          </p>
          <div
            v-if="v.diff"
            class="sp-pack-diff"
          >
            <span class="sp-pack-diff__score"
              >{{ t("SECURITY_POSTURE.RULES.SCORE_FROM", { from: v.diff.scoreBefore }) }} <b>{{ v.diff.scoreAfter }}</b></span
            >
            <span>{{ t("SECURITY_POSTURE.RULES.FINDINGS_DIFF", { open: v.diff.findingsToOpen, close: v.diff.findingsToClose }) }}</span>
            <span v-if="v.diff.added.length"
              >{{ t("SECURITY_POSTURE.RULES.ADDED") }} <code>{{ v.diff.added.join(", ") }}</code></span
            >
            <span v-if="v.diff.changed.length"
              >{{ t("SECURITY_POSTURE.RULES.CHANGED") }} <code>{{ (v.diff.changeNotes?.length ? v.diff.changeNotes : v.diff.changed).join("; ") }}</code></span
            >
            <span v-if="v.diff.removed.length"
              >{{ t("SECURITY_POSTURE.RULES.REMOVED") }} <code>{{ v.diff.removed.join(", ") }}</code></span
            >
            <span
              v-if="!v.diff.added.length && !v.diff.changed.length && !v.diff.removed.length"
              class="sp-note"
              >{{ t("SECURITY_POSTURE.RULES.VERSION_ONLY") }}</span
            >
          </div>
          <div
            v-if="canManage"
            class="sp-actions"
          >
            <VcButton
              icon="lucide-check"
              :loading="busy === v.id"
              @click="activate(v.id)"
              >{{ t("SECURITY_POSTURE.RULES.ACTIVATE") }}</VcButton
            >
            <VcButton
              variant="outline"
              @click="dismiss(v.id)"
              >{{ t("SECURITY_POSTURE.RULES.DISMISS") }}</VcButton
            >
          </div>
        </article>

        <h3 class="sp-section-title">{{ t("SECURITY_POSTURE.RULES.ACTIVE") }}</h3>
        <div class="sp-cards" data-tour="rules-active">
          <article
            v-for="v in active"
            :key="v.id"
            class="sp-card"
          >
            <h4>{{ v.title }}</h4>
            <p>{{ v.packId }} {{ v.version }} · {{ t("SECURITY_POSTURE.RULES.CONTROL_COUNT", { count: v.controlCount }) }} · {{ v.sourceName }}</p>
            <p>{{ t("SECURITY_POSTURE.RULES.ACTIVATED_BY", { date: formatDate(v.activatedDate), user: v.activatedBy }) }}</p>
          </article>
        </div>
        <template v-if="rejected.length">
          <h3 class="sp-section-title">{{ t("SECURITY_POSTURE.RULES.REJECTED") }}</h3>
          <div
            v-for="v in rejected"
            :key="v.id"
            class="sp-note"
          >
            {{ t("SECURITY_POSTURE.RULES.REJECTED_LINE", { pack: v.packId, version: v.version, source: v.sourceName, reason: v.rejectReason }) }}
          </div>
        </template>
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
import { notification, useBlade, useBladeWidgets, usePermissions, type IBladeToolbar, type IWidgetAlert } from "@vc-shell/framework";
import { VcBlade, VcButton, VcContainer } from "@vc-shell/framework/ui";
import { computed, onMounted, ref } from "vue";
import { api, type Control, type RulePackVersion, type RuleSource } from "../api";
import { formatDate, relative } from "../format";
import { t } from "../i18n";
import { sourceFailed } from "../rule-options";

defineBlade({ url: "/security-rules", name: "SecurityPostureRules", isWorkspace: true, permissions: ["security-posture:read"] });

const { openBlade, exposeToChildren } = useBlade();
const { hasAccess } = usePermissions();
const canManage = computed(() => hasAccess("security-posture:manage"));

const loading = ref(false);
const busy = ref<string>();
const packs = ref<RulePackVersion[]>([]);
const sources = ref<RuleSource[]>([]);
const controls = ref<Control[]>([]);

const staged = computed(() => packs.value.filter((p) => p.state === "Staged"));
const active = computed(() => packs.value.filter((p) => p.state === "Active"));
const rejected = computed(() => packs.value.filter((p) => p.state === "Rejected").slice(0, 5));
const subtitle = computed(() =>
  t("SECURITY_POSTURE.RULES.SUBTITLE", { packs: active.value.length, controls: controls.value.length, sources: sources.value.length }),
);

async function load() {
  loading.value = true;
  try {
    [packs.value, sources.value, controls.value] = await Promise.all([api.packs(), api.sources(), api.controls()]);
  } catch (error) {
    notification.error(t("SECURITY_POSTURE.RULES.LOAD_FAILED", { error: (error as Error).message }));
  } finally {
    loading.value = false;
  }
}

async function run<T>(key: string, action: () => Promise<T>, done: (result: T) => string) {
  busy.value = key;
  try {
    const result = await action();
    notification.success(done(result));
    await load();
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    busy.value = undefined;
  }
}

const activate = (id: string) =>
  run(id, () => api.activatePack(id), (v) => t("SECURITY_POSTURE.RULES.ACTIVATED_NOTICE", { pack: v.packId, version: v.version }));
const dismiss = (id: string) => run(id, () => api.dismissPack(id), () => t("SECURITY_POSTURE.RULES.DISMISSED"));

// Sources, controls and the custom rule editor are child blades opened from the widgets; a change made there
// (a source checked, added or deleted, a custom rule staged) reloads this blade through callParent("reload").
const openSources = () => openBlade({ name: "SecurityPostureRuleSources" });
const openControls = () => openBlade({ name: "SecurityPostureRuleControls" });
const openCustom = () => openBlade({ name: "SecurityPostureRuleCustom" });

const failedSources = computed(() => sources.value.filter(sourceFailed));
const sourcesBadge = computed(() => sources.value.length);
const sourcesBadgeVariant = computed(() => (failedSources.value.length ? ("danger" as const) : undefined));
const sourcesAlerts = computed<IWidgetAlert[]>(() =>
  failedSources.value.map((s) => ({
    id: s.id ?? s.name,
    severity: "error",
    text: t("SECURITY_POSTURE.RULES.WIDGET_SOURCE_FAILED", { name: s.name, status: s.lastStatus || t("SECURITY_POSTURE.RULES.STATUS_CHECK_FAILED") }),
    meta: s.lastCheckedDate ? t("SECURITY_POSTURE.RULES.CHECKED_WHEN", { when: relative(s.lastCheckedDate) }) : undefined,
    onOpen: openSources,
  })),
);
const controlsBadge = computed(() => controls.value.length);

// Titles are translation keys: the widget bar translates them, so they follow a language switch.
useBladeWidgets([
  {
    id: "SecurityPostureRuleSourcesWidget",
    icon: "lucide-plug",
    title: "SECURITY_POSTURE.RULES.TAB_SOURCES",
    badge: sourcesBadge,
    badgeVariant: sourcesBadgeVariant,
    alerts: sourcesAlerts,
    loading,
    onClick: openSources,
    onRefresh: load,
  },
  {
    id: "SecurityPostureRuleControlsWidget",
    icon: "lucide-list-checks",
    title: "SECURITY_POSTURE.RULES.TAB_CONTROLS",
    badge: controlsBadge,
    loading,
    onClick: openControls,
    onRefresh: load,
  },
  {
    id: "SecurityPostureRuleCustomWidget",
    icon: "lucide-square-pen",
    title: "SECURITY_POSTURE.RULES.TAB_CUSTOM",
    onClick: openCustom,
  },
]);

exposeToChildren({ reload: load });

const toolbar = computed<IBladeToolbar[]>(() => [
  { id: "refresh", title: t("SECURITY_POSTURE.RULES.REFRESH"), icon: "lucide-refresh-cw", clickHandler: load },
]);

onMounted(load);
</script>

<style lang="scss">
@use "../styles/shared";

.sp-pack-diff {
  display: flex;
  flex-direction: column;
  gap: 4px;
  font-size: 13px;
  overflow-wrap: anywhere;

  code {
    font-size: 12px;
  }

  &__score {
    font-size: 15px;
  }
}
</style>
