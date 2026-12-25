<template>
  <VcBlade
    :title="t('SECURITY_POSTURE.RULES.TITLE')"
    :toolbar-items="toolbar"
    :loading="loading"
    width="70%"
  >
    <VcContainer>
      <!-- nothing until the first load: zero tiles and "never checked" would flash first -->
      <div
        v-if="loaded"
        class="sp-page"
      >
        <!-- At a glance: what runs, whether the sources are healthy, what waits for review. -->
        <div class="sp-kpis sp-kpis--4">
          <button
            type="button"
            class="sp-kpi sp-kpi--info"
            :class="{ 'sp-kpi--zero': !active.length }"
            @click="scrollTo(activeEl)"
          >
            <span class="sp-kpi__value">{{ active.length }}</span>
            <span class="sp-kpi__label">{{ t("SECURITY_POSTURE.RULES.STAT_ACTIVE_PACKS") }}</span>
          </button>
          <button
            type="button"
            class="sp-kpi sp-kpi--info"
            :class="{ 'sp-kpi--zero': !controls.length }"
            @click="openControls"
          >
            <span class="sp-kpi__value">{{ controls.length }}</span>
            <span class="sp-kpi__label">{{ t("SECURITY_POSTURE.RULES.STAT_ACTIVE_CONTROLS") }}</span>
          </button>
          <button
            type="button"
            class="sp-kpi"
            :class="failedSources.length ? 'sp-kpi--danger' : 'sp-kpi--info'"
            @click="openSources()"
          >
            <span class="sp-kpi__value">{{ sources.length }}</span>
            <span class="sp-kpi__label">{{ t("SECURITY_POSTURE.RULES.STAT_SOURCES") }}</span>
            <span
              v-if="failedSources.length"
              class="sp-kpi__alert"
              >{{ t("SECURITY_POSTURE.RULES.STAT_SOURCES_FAILING", { count: failedSources.length }) }}</span
            >
          </button>
          <button
            type="button"
            class="sp-kpi"
            :class="staged.length ? 'sp-kpi--warn' : 'sp-kpi--zero'"
            @click="scrollTo(updatesEl)"
          >
            <span class="sp-kpi__value">{{ staged.length }}</span>
            <span class="sp-kpi__label">{{ t("SECURITY_POSTURE.RULES.STAT_UPDATES") }}</span>
          </button>
        </div>

        <div
          v-if="canManage"
          class="sp-actions"
        >
          <VcButton
            size="sm"
            variant="outline"
            icon="lucide-git-branch"
            @click="connectGitHub"
            >{{ t("SECURITY_POSTURE.RULES.CONNECT_GITHUB") }}</VcButton
          >
        </div>

        <!-- Updates: each staged version with its dry-run impact and what changes in its controls. -->
        <section
          ref="updatesEl"
          class="sp-rules-section"
        >
          <h3 class="sp-section-title">{{ t("SECURITY_POSTURE.RULES.UPDATES_TITLE") }}</h3>
          <div
            v-if="!staged.length"
            class="sp-panel sp-rules-empty"
          >
            <p class="sp-rules-empty__text">
              {{
                lastChecked
                  ? t("SECURITY_POSTURE.RULES.NOTHING_TO_REVIEW", { when: relative(lastChecked) })
                  : t("SECURITY_POSTURE.RULES.NOTHING_TO_REVIEW_NEVER")
              }}
            </p>
            <VcButton
              size="sm"
              variant="ghost"
              icon="lucide-refresh-cw"
              @click="openSources()"
              >{{ t("SECURITY_POSTURE.RULES.GO_TO_SOURCES") }}</VcButton
            >
          </div>
          <article
            v-for="v in staged"
            :key="v.id"
            class="sp-card sp-update"
          >
            <div class="sp-update__header">
              <h4>
                {{ v.title }} <span class="sp-update__version">{{ v.version }}</span>
              </h4>
              <VcStatus
                v-if="!v.diff?.previousVersion"
                variant="info"
                >{{ t("SECURITY_POSTURE.RULES.NEW_PACK") }}</VcStatus
              >
            </div>
            <p>
              <template v-if="v.diff?.previousVersion">{{ t("SECURITY_POSTURE.RULES.REPLACES", { version: v.diff.previousVersion }) }} · </template
              >{{ t("SECURITY_POSTURE.RULES.FROM_SOURCE", { source: v.sourceName }) }} · {{ relative(v.createdDate) }}
            </p>

            <div
              v-if="v.diff"
              class="sp-tags"
            >
              <span
                class="sp-tag"
                :class="scoreTone(v.diff)"
                >{{ t("SECURITY_POSTURE.RULES.IMPACT_SCORE", { from: v.diff.scoreBefore, to: v.diff.scoreAfter }) }}</span
              >
              <span
                v-if="v.diff.findingsToOpen"
                class="sp-tag sp-tag--danger"
                >{{ t("SECURITY_POSTURE.RULES.IMPACT_OPEN", { count: v.diff.findingsToOpen }) }}</span
              >
              <span
                v-if="v.diff.findingsToClose"
                class="sp-tag sp-tag--success"
                >{{ t("SECURITY_POSTURE.RULES.IMPACT_CLOSE", { count: v.diff.findingsToClose }) }}</span
              >
              <span
                v-if="!v.diff.findingsToOpen && !v.diff.findingsToClose"
                class="sp-tag"
                >{{ t("SECURITY_POSTURE.RULES.IMPACT_NONE") }}</span
              >
            </div>

            <div
              v-if="v.diff"
              class="sp-update__changes"
            >
              <div
                v-for="group in changeGroups(v.diff)"
                :key="group.key"
                class="sp-update__group"
              >
                <span class="sp-update__label">{{ group.label }}</span>
                <span class="sp-tags">
                  <span
                    v-for="c in group.items"
                    :key="c.id"
                    class="sp-tag sp-tag--code"
                    :class="group.tone"
                    :title="c.note"
                    >{{ c.id }}<small v-if="c.note"> · {{ c.note }}</small></span
                  >
                </span>
              </div>
              <div
                v-if="v.diff.ignored?.length"
                class="sp-update__group"
              >
                <span class="sp-update__label">{{ t("SECURITY_POSTURE.RULES.IGNORED") }}</span>
                <span
                  class="sp-tags"
                  :title="v.diff.ignored.join(', ')"
                >
                  <span
                    v-for="id in v.diff.ignored.slice(0, IGNORED_SHOWN)"
                    :key="id"
                    class="sp-tag sp-tag--code"
                    >{{ id }}</span
                  >
                  <span
                    v-if="v.diff.ignored.length > IGNORED_SHOWN"
                    class="sp-tag"
                    >{{ t("SECURITY_POSTURE.RULES.MORE", { count: v.diff.ignored.length - IGNORED_SHOWN }) }}</span
                  >
                </span>
              </div>
              <p
                v-if="v.diff.ignored?.length"
                class="sp-note"
              >
                {{ t("SECURITY_POSTURE.RULES.IGNORED_NOTE") }}
              </p>
              <p
                v-for="note in otherNotes(v.diff)"
                :key="note"
                class="sp-note"
              >
                {{ note }}
              </p>
              <p
                v-if="!v.diff.added.length && !v.diff.changed.length && !v.diff.removed.length && !v.diff.ignored?.length"
                class="sp-note"
              >
                {{ t("SECURITY_POSTURE.RULES.VERSION_ONLY") }}
              </p>
            </div>

            <div
              v-if="canManage"
              class="sp-actions sp-update__actions"
            >
              <p
                v-if="selfBlock(v)"
                class="sp-update__self"
              >
                {{ selfBlock(v) }}
              </p>
              <p
                v-else-if="changesNothing(v)"
                class="sp-update__self"
              >
                {{ t("SECURITY_POSTURE.RULES.CHANGES_NOTHING") }}
              </p>
              <VcButton
                v-if="!selfBlock(v)"
                icon="lucide-check"
                :variant="changesNothing(v) ? 'outline' : undefined"
                :loading="busy === v.id"
                :disabled="!!busy && busy !== v.id"
                @click="activate(v.id)"
                >{{ t("SECURITY_POSTURE.RULES.ACTIVATE") }}</VcButton
              >
              <VcButton
                :variant="changesNothing(v) ? undefined : 'outline'"
                :disabled="!!busy"
                @click="dismiss(v.id)"
                >{{ t("SECURITY_POSTURE.RULES.DISMISS") }}</VcButton
              >
            </div>
          </article>
        </section>

        <section
          ref="activeEl"
          class="sp-rules-section"
        >
          <h3 class="sp-section-title">{{ t("SECURITY_POSTURE.RULES.ACTIVE") }}</h3>
          <div
            class="sp-cards"
            data-tour="rules-active"
          >
            <EmptyState
              v-if="!loading && !active.length"
              icon="lucide-package"
              :title="t('SECURITY_POSTURE.RULES.NO_ACTIVE')"
              :text="t('SECURITY_POSTURE.RULES.NO_ACTIVE_TEXT')"
            />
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
        </section>

        <details
          v-if="skipped.length"
          class="sp-skipped"
        >
          <summary>{{ t("SECURITY_POSTURE.RULES.SKIPPED_VERSIONS", { count: skipped.length }) }}</summary>
          <ul>
            <li
              v-for="v in skipped"
              :key="v.id"
            >
              <b>{{ v.packId }} {{ v.version }}</b> · {{ v.sourceName }}<template v-if="v.rejectReason">: {{ v.rejectReason }}</template>
            </li>
          </ul>
        </details>
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
import { notification, useBlade, useBladeWidgets, usePermissions, useUser, type IBladeToolbar, type IWidgetAlert } from "@vc-shell/framework";
import { VcBlade, VcButton, VcContainer, VcStatus } from "@vc-shell/framework/ui";
import { computed, onMounted, ref } from "vue";
import EmptyState from "../components/EmptyState.vue";
import { api, type Control, type PackDiff, type RulePackVersion, type RuleSource } from "../api";
import { formatDate, relative } from "../format";
import { sameUser } from "../guard-format";
import { t } from "../i18n";
import { useRefreshOnReturn } from "../refresh-on-return";
import { sourceFailed } from "../rule-options";

defineBlade({ url: "/security-rules", name: "SecurityPostureRules", isWorkspace: true, permissions: ["security-posture:read"] });

const CUSTOM_SOURCE_ID = "custom";

const { openBlade, exposeToChildren } = useBlade();
const { hasAccess } = usePermissions();
const { user } = useUser();
const canManage = computed(() => hasAccess("security-posture:manage"));

const loading = ref(false);
const loaded = ref(false);
const busy = ref<string>();
const packs = ref<RulePackVersion[]>([]);
const sources = ref<RuleSource[]>([]);
const controls = ref<Control[]>([]);
const updatesEl = ref<HTMLElement>();
const activeEl = ref<HTMLElement>();

const staged = computed(() => packs.value.filter((p) => p.state === "Staged"));
const active = computed(() => packs.value.filter((p) => p.state === "Active"));
// Versions that never ran: refused by a check, dismissed, or overtaken by a newer one before anyone activated them.
const skipped = computed(() =>
  packs.value
    .filter((p) => p.state === "Rejected" || p.state === "Dismissed" || (p.state === "Superseded" && !p.activatedDate))
    .sort((a, b) => (b.createdDate ?? "").localeCompare(a.createdDate ?? ""))
    .slice(0, 20),
);

/** The latest check of any source that fetches something (not the built-in pack or custom rules). */
const lastChecked = computed(() =>
  sources.value
    .filter((s) => s.enabled && s.kind !== "Builtin" && s.id !== CUSTOM_SOURCE_ID && s.lastCheckedDate)
    .map((s) => s.lastCheckedDate!)
    .sort()
    .pop(),
);

async function load() {
  loading.value = true;
  try {
    [packs.value, sources.value, controls.value] = await Promise.all([api.packs(), api.sources(), api.controls()]);
    loaded.value = true;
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

/**
 * Four eyes, as the server enforces it: the person who last configured a source (or wrote a custom rule) can't activate
 * what it brings in. The built-in pack is exempt. Returns the note to show instead of Activate, or nothing.
 */
function selfBlock(v: RulePackVersion): string | undefined {
  const me = user.value?.userName;
  if (!me) return undefined;
  if (v.sourceId === CUSTOM_SOURCE_ID && sameUser(v.createdBy, me)) return t("SECURITY_POSTURE.RULES.SELF_AUTHORED");
  const source = sources.value.find((s) => s.id === v.sourceId);
  if (source && source.kind !== "Builtin" && sameUser(source.configuredBy ?? source.createdBy, me)) return t("SECURITY_POSTURE.RULES.SELF_CONFIGURED");
  return undefined;
}

function scoreTone(diff: PackDiff) {
  if (diff.scoreAfter > diff.scoreBefore) return "sp-tag--success";
  if (diff.scoreAfter < diff.scoreBefore) return "sp-tag--danger";
  return "";
}

/** The server writes one note per changed control as "ID: title, check, …"; other notes (ignored controls) stand alone. */
function noteFor(diff: PackDiff, id: string) {
  const prefix = `${id.toLowerCase()}:`;
  const note = diff.changeNotes?.find((n) => n.toLowerCase().startsWith(prefix));
  return note?.slice(prefix.length).trim();
}

function otherNotes(diff: PackDiff) {
  const ids = diff.changed.map((id) => `${id.toLowerCase()}:`);
  return (diff.changeNotes ?? []).filter((n) => !ids.some((p) => n.toLowerCase().startsWith(p)));
}

/** every control of the version is ignored: activating it changes nothing that runs */
function changesNothing(v: RulePackVersion) {
  const d = v.diff;
  return !!d?.ignored?.length && !d.added.length && !d.changed.length && !d.removed.length;
}

/** ignored VC- ids shown before "+n more"; all of them are in the tooltip */
const IGNORED_SHOWN = 6;

function changeGroups(diff: PackDiff) {
  return [
    { key: "added", label: t("SECURITY_POSTURE.RULES.ADDED"), tone: "sp-tag--success", items: diff.added.map((id) => ({ id, note: undefined as string | undefined })) },
    { key: "changed", label: t("SECURITY_POSTURE.RULES.CHANGED"), tone: "sp-tag--warn", items: diff.changed.map((id) => ({ id, note: noteFor(diff, id) })) },
    { key: "removed", label: t("SECURITY_POSTURE.RULES.REMOVED"), tone: "sp-tag--danger", items: diff.removed.map((id) => ({ id, note: undefined as string | undefined })) },
  ].filter((g) => g.items.length);
}

function scrollTo(el?: HTMLElement) {
  el?.scrollIntoView({ behavior: "smooth", block: "start" });
}

// Sources, controls and the custom rule editor are child blades opened from the widgets and the summary; a change made
// there (a source checked, added or deleted, a custom rule staged) reloads this blade through callParent("reload").
const openSources = (options?: { add?: RuleSource["kind"] }) => openBlade({ name: "SecurityPostureRuleSources", options });
const openControls = () => openBlade({ name: "SecurityPostureRuleControls" });
const openCustom = () => openBlade({ name: "SecurityPostureRuleCustom" });
const connectGitHub = () => openSources({ add: "GitHubRepository" });

const failedSources = computed(() => sources.value.filter(sourceFailed));
const sourcesBadge = computed(() => sources.value.length);
const sourcesBadgeVariant = computed(() => (failedSources.value.length ? ("danger" as const) : undefined));
const sourcesAlerts = computed<IWidgetAlert[]>(() =>
  failedSources.value.map((s) => ({
    id: s.id ?? s.name,
    severity: "error",
    text: t("SECURITY_POSTURE.RULES.WIDGET_SOURCE_FAILED", { name: s.name, status: s.lastStatus || t("SECURITY_POSTURE.RULES.STATUS_CHECK_FAILED") }),
    meta: s.lastCheckedDate ? t("SECURITY_POSTURE.RULES.CHECKED_WHEN", { when: relative(s.lastCheckedDate) }) : undefined,
    onOpen: () => openSources(),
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
    onClick: () => openSources(),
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
]);

onMounted(load);

useRefreshOnReturn(load);
</script>

<style lang="scss">
@use "../styles/shared";

// two classes: the shared .sp-kpis container query (3 columns under 760 px) comes later and would win
.sp-kpis.sp-kpis--4 {
  grid-template-columns: repeat(4, minmax(0, 1fr));

  @container (max-width: 560px) {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

.sp-rules-section {
  display: flex;
  flex-direction: column;
  gap: 10px;
  scroll-margin-top: 8px;
}

.sp-panel.sp-rules-empty {
  flex-direction: row;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;

  &__text {
    margin: 0;
    font-size: 13px;
    color: var(--fg-2, #737373);
  }
}

.sp-update {
  &__header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;

    h4 {
      min-width: 0;
      overflow-wrap: anywhere;
    }
  }

  &__version {
    font-weight: 600;
    color: var(--fg-2, #737373);
  }

  &__changes {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  &__group {
    display: grid;
    grid-template-columns: 72px minmax(0, 1fr);
    gap: 8px;
    align-items: baseline;

    @container (max-width: 420px) {
      grid-template-columns: minmax(0, 1fr);
      gap: 4px;
    }
  }

  &__label {
    font-size: 12px;
    font-weight: 600;
    color: var(--fg-2, #737373);
  }

  &__actions {
    align-items: center;
    padding-top: 4px;
  }

  // Shown instead of Activate when the server would refuse it (four eyes).
  &__self {
    margin: 0;
    flex: 1 1 220px;
    font-size: 13px;
    color: var(--fg-2, #737373);
  }
}

.sp-skipped {
  font-size: 13px;
  color: var(--fg-2, #737373);

  summary {
    cursor: pointer;
    font-weight: 600;
    padding: 6px 0;
    min-height: 32px;
  }

  ul {
    margin: 4px 0 0;
    padding-inline-start: 18px;
    display: flex;
    flex-direction: column;
    gap: 4px;
    overflow-wrap: anywhere;
  }
}
</style>
