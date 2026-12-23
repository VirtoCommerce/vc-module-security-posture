<template>
  <VcBlade
    :title="t('SECURITY_POSTURE.RULES.TAB_SOURCES')"
    :subtitle="t('SECURITY_POSTURE.RULES.SOURCES_SUBTITLE', { count: sources.length })"
    :toolbar-items="toolbar"
    :loading="loading"
    width="50%"
  >
    <VcContainer>
      <div class="sp-page">
        <VcCard
          v-if="editing"
          :header="editing.id ? t('SECURITY_POSTURE.RULES.EDIT_SOURCE', { name: editing.name }) : t('SECURITY_POSTURE.RULES.ADD_A_SOURCE')"
          icon="lucide-git-branch"
        >
          <div
            ref="formEl"
            class="sp-form sp-card-body"
          >
            <VcSelect
              v-model="editing.kind"
              :label="t('SECURITY_POSTURE.RULES.KIND')"
              :options="kinds"
              option-value="value"
              option-label="label"
              :clearable="false"
              :disabled="editing.isSystem"
            />
            <VcHint>{{ editing.id === PRIVATE_FEED ? t("SECURITY_POSTURE.RULES.HINT_VIRTO_PRIVATE") : KIND_HINTS[editing.kind] }}</VcHint>
            <VcInput
              v-model="editing.name"
              :label="t('SECURITY_POSTURE.RULES.NAME')"
              :placeholder="t('SECURITY_POSTURE.RULES.NAME_PLACEHOLDER')"
            />
            <VcInput
              v-if="needsLocation"
              v-model="editing.location"
              :label="locationLabel"
              :placeholder="locationPlaceholder"
              :disabled="editing.isSystem && editing.id === PUBLIC_FEED"
            />
            <template v-if="editing.kind === 'GitHubRepository'">
              <VcInput
                v-model="editing.path"
                :label="t('SECURITY_POSTURE.RULES.REPO_FOLDER')"
                placeholder="rules"
              />
              <VcInput
                v-model="editing.ref"
                :label="t('SECURITY_POSTURE.RULES.BRANCH_OR_TAG')"
                placeholder="main"
              />
            </template>
            <VcInput
              v-if="editing.kind === 'Feed'"
              v-model="editing.ref"
              :label="t('SECURITY_POSTURE.RULES.TRUSTED_KEY')"
              placeholder="44374b8b481466d3"
              :disabled="editing.isSystem"
            />
            <VcInput
              v-if="editing.kind === 'GitHubRepository' || editing.kind === 'GitHubAdvisories'"
              v-model="tokenInput"
              type="password"
              :label="editing.hasToken ? t('SECURITY_POSTURE.RULES.TOKEN_SAVED') : t('SECURITY_POSTURE.RULES.TOKEN_OPTIONAL')"
              placeholder="github_pat_…"
            />
            <VcInput
              v-if="editing.kind === 'Feed'"
              v-model="tokenInput"
              type="password"
              :label="editing.hasToken ? t('SECURITY_POSTURE.RULES.TOKEN_SAVED') : t('SECURITY_POSTURE.RULES.SAS_TOKEN')"
              placeholder="sv=…&amp;sig=…"
            />
            <VcSwitch
              v-model="editing.autoActivate"
              :label="t('SECURITY_POSTURE.RULES.AUTO_ACTIVATE')"
            />
            <VcSwitch
              v-model="editing.enabled"
              :label="t('SECURITY_POSTURE.RULES.ENABLED')"
            />
            <div class="sp-actions">
              <VcButton
                :loading="busy === 'save'"
                :disabled="!canSave"
                @click="saveSource"
                >{{ t("SECURITY_POSTURE.RULES.SAVE_AND_CHECK") }}</VcButton
              >
              <VcButton
                variant="ghost"
                @click="editing = undefined"
                >{{ t("SECURITY_POSTURE.RULES.CANCEL") }}</VcButton
              >
            </div>
          </div>
        </VcCard>

        <EmptyState
          v-if="!loading && !sources.length && !editing"
          icon="lucide-database"
          :title="t('SECURITY_POSTURE.RULES.NO_SOURCES')"
          :text="t('SECURITY_POSTURE.RULES.NO_SOURCES_TEXT')"
          :action-label="canManage ? t('SECURITY_POSTURE.RULES.ADD_SOURCE') : undefined"
          action-icon="lucide-plus"
          @action="startNew()"
        />

        <section
          v-for="group in groups"
          :key="group.key"
          class="sp-source-group"
        >
          <h3 class="sp-section-title">{{ group.label }}</h3>
          <article
            v-for="s in group.items"
            :key="s.id"
            class="sp-card"
            :data-tour="s.kind === 'GitHubRepository' ? 'source-github' : 'source'"
          >
            <div class="sp-source__header">
              <h4>{{ s.name }}</h4>
              <VcStatus :variant="sourceStatus(s).variant">{{ sourceStatus(s).label }}</VcStatus>
            </div>
            <p v-if="s.id === 'custom'">{{ t("SECURITY_POSTURE.RULES.CUSTOM_SOURCE_NOTE_BLADE") }}</p>
            <p v-else-if="s.id === PRIVATE_FEED && !s.hasToken">{{ t("SECURITY_POSTURE.RULES.HINT_VIRTO_PRIVATE") }}</p>
            <p
              v-else
              class="sp-source__meta"
            >
              <span>{{ kindLabel(s.kind) }}</span>
              <span
                v-if="fullLocation(s)"
                class="sp-source__location"
                :title="fullLocation(s)"
                >{{ shortLocation(s) }}</span
              >
              <span v-if="s.hasToken">{{ t("SECURITY_POSTURE.RULES.TOKEN_SAVED_SHORT") }}</span>
            </p>
            <p v-if="s.lastCheckedDate">
              {{ t("SECURITY_POSTURE.RULES.CHECKED_WHEN", { when: relative(s.lastCheckedDate) }) }}<template v-if="s.lastStatus">: {{ s.lastStatus }}</template>
            </p>
            <div
              v-if="canManage"
              class="sp-actions"
            >
              <VcButton
                v-if="s.kind !== 'Builtin' && s.id !== 'custom'"
                size="sm"
                variant="outline"
                icon="lucide-refresh-cw"
                :loading="busy === s.id"
                @click="check(s.id!)"
                >{{ t("SECURITY_POSTURE.RULES.CHECK_NOW") }}</VcButton
              >
              <VcButton
                v-if="!s.isSystem || s.kind === 'Feed'"
                size="sm"
                :variant="s.id === PRIVATE_FEED && !s.hasToken ? 'primary' : 'ghost'"
                @click="edit(s)"
                >{{ s.id === PRIVATE_FEED && !s.hasToken ? t("SECURITY_POSTURE.RULES.ENTER_TOKEN") : t("SECURITY_POSTURE.RULES.EDIT") }}</VcButton
              >
              <VcButton
                v-if="!s.isSystem"
                size="sm"
                variant="ghost"
                @click="remove(s)"
                >{{ t("SECURITY_POSTURE.RULES.DELETE") }}</VcButton
              >
            </div>
          </article>
        </section>
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
import { notification, useBlade, usePermissions, usePopup, type IBladeToolbar } from "@vc-shell/framework";
import { VcBlade, VcButton, VcCard, VcContainer, VcHint, VcInput, VcSelect, VcStatus, VcSwitch } from "@vc-shell/framework/ui";
import { computed, nextTick, onMounted, ref, watch } from "vue";
import EmptyState from "../components/EmptyState.vue";
import { api, type RuleSource } from "../api";
import { relative } from "../format";
import { t } from "../i18n";
import { useRefreshOnReturn } from "../refresh-on-return";
import { PRIVATE_FEED, PUBLIC_FEED, sourceKinds, sourceStatus } from "../rule-options";

defineBlade({ url: "/security-rule-sources", name: "SecurityPostureRuleSources", permissions: ["security-posture:read"] });

const { callParent, options } = useBlade<{ add?: RuleSource["kind"] }>();
const { hasAccess } = usePermissions();
const { showConfirmation } = usePopup();
const canManage = computed(() => hasAccess("security-posture:manage"));

const kinds = computed(sourceKinds);
const KIND_HINTS = computed<Record<string, string>>(() => ({
  GitHubRepository: t("SECURITY_POSTURE.RULES.HINT_GITHUB_REPOSITORY"),
  GitHubAdvisories: t("SECURITY_POSTURE.RULES.HINT_GITHUB_ADVISORIES"),
  Osv: t("SECURITY_POSTURE.RULES.HINT_OSV"),
  Kev: t("SECURITY_POSTURE.RULES.HINT_KEV"),
  Feed: t("SECURITY_POSTURE.RULES.HINT_FEED"),
  LocalFolder: t("SECURITY_POSTURE.RULES.HINT_LOCAL_FOLDER"),
  Builtin: "",
}));

const loading = ref(false);
const busy = ref<string>();
const sources = ref<RuleSource[]>([]);
const editing = ref<RuleSource>();
const tokenInput = ref("");
const formEl = ref<HTMLElement>();

// Rule packs first (what runs), then the vulnerability data the supply-chain check reads.
const PACK_KINDS: RuleSource["kind"][] = ["Builtin", "LocalFolder", "Feed", "GitHubRepository"];
const groups = computed(() =>
  [
    { key: "packs", label: t("SECURITY_POSTURE.RULES.GROUP_RULE_PACKS"), items: sources.value.filter((s) => PACK_KINDS.includes(s.kind)) },
    { key: "vulnerabilities", label: t("SECURITY_POSTURE.RULES.GROUP_VULNERABILITY_DATA"), items: sources.value.filter((s) => !PACK_KINDS.includes(s.kind)) },
  ].filter((g) => g.items.length),
);

const kindLabel = (kind: string) => kinds.value.find((k) => k.value === kind)?.label ?? kind;

/** owner/repo / folder @ ref, or the URL or folder as it was entered */
function fullLocation(s: RuleSource) {
  return [s.location, s.path ? `/ ${s.path}` : "", s.ref ? `@ ${s.ref}` : ""].filter(Boolean).join(" ");
}

/** Long URLs and paths keep their start and end; the full value is in the title. */
function shortLocation(s: RuleSource, max = 48) {
  const full = fullLocation(s).replace(/^https?:\/\//i, "");
  return full.length <= max ? full : `${full.slice(0, 20)}…${full.slice(-(max - 21))}`;
}

// A GitHub repository needs only the repository: the name falls back to it.
const canSave = computed(() => !!(editing.value?.name?.trim() || (editing.value?.kind === "GitHubRepository" && editing.value.location?.trim())));

const needsLocation = computed(() => editing.value && editing.value.kind !== "GitHubAdvisories");
const locationLabel = computed(
  () =>
    (
      {
        GitHubRepository: t("SECURITY_POSTURE.RULES.LOCATION_REPOSITORY"),
        Osv: t("SECURITY_POSTURE.RULES.LOCATION_ADDRESS"),
        Kev: t("SECURITY_POSTURE.RULES.LOCATION_ADDRESS_OR_FILE"),
        Feed: t("SECURITY_POSTURE.RULES.LOCATION_FEED"),
        LocalFolder: t("SECURITY_POSTURE.RULES.LOCATION_FOLDER"),
      } as Record<string, string>
    )[editing.value?.kind ?? ""] ?? t("SECURITY_POSTURE.RULES.LOCATION"),
);
const locationPlaceholder = computed(
  () =>
    (
      {
        GitHubRepository: "VirtoCommerce/security-posture-rules",
        Osv: "https://api.osv.dev",
        Kev: "",
        Feed: t("SECURITY_POSTURE.RULES.LOCATION_FEED_PLACEHOLDER", { url: "https://…/feed/", folder: "C:\\rules\\feeds\\virto-public" }),
        LocalFolder: "C:\\rules",
      } as Record<string, string>
    )[editing.value?.kind ?? ""] ?? "",
);

async function load() {
  loading.value = true;
  try {
    sources.value = await api.sources();
  } catch (error) {
    notification.error(t("SECURITY_POSTURE.RULES.LOAD_FAILED", { error: (error as Error).message }));
  } finally {
    loading.value = false;
  }
}

/** A source change can bring or drop packs: the Rules blade reloads its updates and widgets too. */
async function changed() {
  await Promise.all([load(), callParent("reload").catch(() => undefined)]);
}

async function run<T>(key: string, action: () => Promise<T>, done: (result: T) => string) {
  busy.value = key;
  try {
    const result = await action();
    notification.success(done(result));
    await changed();
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    busy.value = undefined;
  }
}

const check = (id: string) =>
  run(id, () => api.checkSource(id), (s) =>
    s.lastCheckSucceeded
      ? t("SECURITY_POSTURE.RULES.CHECKED_NOTICE", { status: s.lastStatus })
      : t("SECURITY_POSTURE.RULES.CHECK_FAILED_NOTICE", { status: s.lastStatus }),
  );

function startNew(kind: RuleSource["kind"] = "GitHubRepository") {
  tokenInput.value = "";
  editing.value = { name: "", kind, enabled: true, autoActivate: false, priority: 50 };
}

/** Opened with { add: kind } (e.g. "Connect a GitHub repository" on the Rules blade): the add form is ready to type in. */
async function openAddFromOptions() {
  const kind = options.value?.add;
  if (!kind || !canManage.value) return;
  startNew(kind);
  await nextTick();
  // the first text field after the kind select (the name)
  formEl.value?.querySelector<HTMLInputElement>(".vc-input input")?.focus();
}

watch(() => options.value?.add, openAddFromOptions);

function edit(source: RuleSource) {
  tokenInput.value = "";
  editing.value = { ...source };
}

async function saveSource() {
  if (!editing.value) return;
  const name = editing.value.name?.trim() || editing.value.location?.trim() || "";
  const source = { ...editing.value, name, token: tokenInput.value ? tokenInput.value : undefined };
  busy.value = "save";
  try {
    const saved = await api.saveSource(source);
    const checked = await api.checkSource(saved.id!);
    editing.value = undefined;
    tokenInput.value = "";
    if (checked.lastCheckSucceeded) notification.success(t("SECURITY_POSTURE.RULES.SAVED_CHECKED", { status: checked.lastStatus }));
    else notification.warning(t("SECURITY_POSTURE.RULES.SAVED_CHECK_FAILED", { status: checked.lastStatus }));
    await changed();
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    busy.value = undefined;
  }
}

async function remove(source: RuleSource) {
  if (!(await showConfirmation(t("SECURITY_POSTURE.RULES.DELETE_CONFIRM", { name: source.name })))) return;
  await run("delete", () => api.deleteSource(source.id!), () => t("SECURITY_POSTURE.RULES.DELETED"));
}

const toolbar = computed<IBladeToolbar[]>(() => [
  {
    id: "add",
    title: t("SECURITY_POSTURE.RULES.ADD_SOURCE"),
    icon: "lucide-plus",
    isVisible: canManage.value,
    disabled: !!editing.value,
    clickHandler: () => startNew(),
  },
]);

onMounted(() => {
  void load();
  void openAddFromOptions();
});

useRefreshOnReturn(load);
</script>

<style lang="scss">
@use "../styles/shared";

.sp-card-body {
  padding: 4px 16px 16px;
}

.sp-source-group {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.sp-source__meta {
  display: flex;
  flex-wrap: wrap;
  gap: 0 6px;

  > span + span::before {
    content: "·";
    margin-inline-end: 6px;
  }
}

.sp-source__location {
  min-width: 0;
  overflow-wrap: anywhere;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 12px;
}

.sp-source__header {
  display: flex;
  justify-content: space-between;
  gap: 8px;
  align-items: center;
  flex-wrap: wrap;

  h4 {
    min-width: 0;
    overflow-wrap: anywhere;
  }
}
</style>
