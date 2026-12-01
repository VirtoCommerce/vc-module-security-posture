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
          <div class="sp-form sp-card-body">
            <VcSelect
              v-model="editing.kind"
              :label="t('SECURITY_POSTURE.RULES.KIND')"
              :options="kinds"
              option-value="value"
              option-label="label"
              :clearable="false"
            />
            <VcHint>{{ KIND_HINTS[editing.kind] }}</VcHint>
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
            />
            <VcInput
              v-if="editing.kind === 'GitHubRepository' || editing.kind === 'GitHubAdvisories'"
              v-model="tokenInput"
              type="password"
              :label="editing.hasToken ? t('SECURITY_POSTURE.RULES.TOKEN_SAVED') : t('SECURITY_POSTURE.RULES.TOKEN_OPTIONAL')"
              placeholder="github_pat_…"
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
                :disabled="!editing.name"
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

        <p
          v-if="!loading && !sources.length"
          class="sp-empty"
        >
          {{ t("SECURITY_POSTURE.RULES.NO_SOURCES") }}
        </p>

        <article
          v-for="s in sources"
          :key="s.id"
          class="sp-card"
          :data-tour="s.kind === 'GitHubRepository' ? 'source-github' : 'source'"
        >
          <div class="sp-source__header">
            <h4>{{ s.name }}</h4>
            <VcStatus :variant="sourceStatus(s).variant">{{ sourceStatus(s).label }}</VcStatus>
          </div>
          <p v-if="s.id === 'custom'">{{ t("SECURITY_POSTURE.RULES.CUSTOM_SOURCE_NOTE_BLADE") }}</p>
          <p v-else>
            {{ kinds.find((k) => k.value === s.kind)?.label ?? s.kind }}<template v-if="s.location"> · {{ s.location }}</template
            ><template v-if="s.path"> / {{ s.path }}</template><template v-if="s.ref"> @ {{ s.ref }}</template
            ><template v-if="s.hasToken"> · {{ t("SECURITY_POSTURE.RULES.TOKEN_SAVED_SHORT") }}</template>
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
              v-if="!s.isSystem"
              size="sm"
              variant="ghost"
              @click="edit(s)"
              >{{ t("SECURITY_POSTURE.RULES.EDIT") }}</VcButton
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
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
import { notification, useBlade, usePermissions, usePopup, type IBladeToolbar } from "@vc-shell/framework";
import { VcBlade, VcButton, VcCard, VcContainer, VcHint, VcInput, VcSelect, VcStatus, VcSwitch } from "@vc-shell/framework/ui";
import { computed, onMounted, ref } from "vue";
import { api, type RuleSource } from "../api";
import { relative } from "../format";
import { t } from "../i18n";
import { sourceKinds, sourceStatus } from "../rule-options";

defineBlade({ url: "/security-rule-sources", name: "SecurityPostureRuleSources", permissions: ["security-posture:read"] });

const { callParent } = useBlade();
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

function startNew() {
  tokenInput.value = "";
  editing.value = { name: "", kind: "GitHubRepository", enabled: true, autoActivate: false, priority: 50 };
}

function edit(source: RuleSource) {
  tokenInput.value = "";
  editing.value = { ...source };
}

async function saveSource() {
  if (!editing.value) return;
  const source = { ...editing.value, token: tokenInput.value ? tokenInput.value : undefined };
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
    clickHandler: startNew,
  },
  { id: "refresh", title: t("SECURITY_POSTURE.RULES.REFRESH"), icon: "lucide-refresh-cw", clickHandler: load },
]);

onMounted(load);
</script>

<style lang="scss">
@use "../styles/shared";

.sp-card-body {
  padding: 4px 16px 16px;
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
