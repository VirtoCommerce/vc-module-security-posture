<template>
  <VcBlade
    title="Rules"
    :subtitle="subtitle"
    :toolbar-items="toolbar"
    :loading="loading"
    width="70%"
  >
    <VcContainer>
      <div class="sp-page">
        <div
          class="sp-filters" data-tour="rules-tabs"
          role="tablist"
          aria-label="Rules"
        >
          <button
            v-for="t in TABS"
            :key="t.id"
            type="button"
            role="tab"
            class="sp-chip"
            :class="{ 'sp-chip--active': tab === t.id }"
            :aria-selected="tab === t.id"
            @click="tab = t.id"
          >
            {{ t.label }}<template v-if="t.id === 'updates' && staged.length"> · {{ staged.length }}</template>
          </button>
        </div>

        <!-- Updates: staged versions with their dry-run diff, and the active packs -->
        <template v-if="tab === 'updates'">
          <p
            v-if="!staged.length"
            class="sp-empty"
          >
            No rule update waits for review. Sources are checked every hour.
          </p>
          <article
            v-for="v in staged"
            :key="v.id"
            class="sp-card"
          >
            <h4>{{ v.title }} {{ v.version }}</h4>
            <p>
              from {{ v.sourceName }}<template v-if="v.diff?.previousVersion"> · replaces {{ v.diff.previousVersion }}</template> · {{ v.controlCount }} controls ·
              {{ relative(v.createdDate) }}
            </p>
            <div
              v-if="v.diff"
              class="sp-pack-diff"
            >
              <span class="sp-pack-diff__score"
                >Score {{ v.diff.scoreBefore }} → <b>{{ v.diff.scoreAfter }}</b></span
              >
              <span>{{ v.diff.findingsToOpen }} findings would open, {{ v.diff.findingsToClose }} would close</span>
              <span v-if="v.diff.added.length"
                >Added: <code>{{ v.diff.added.join(", ") }}</code></span
              >
              <span v-if="v.diff.changed.length"
                >Changed: <code>{{ (v.diff.changeNotes?.length ? v.diff.changeNotes : v.diff.changed).join("; ") }}</code></span
              >
              <span v-if="v.diff.removed.length"
                >Removed: <code>{{ v.diff.removed.join(", ") }}</code></span
              >
              <span
                v-if="!v.diff.added.length && !v.diff.changed.length && !v.diff.removed.length"
                class="sp-note"
                >No rule changed; only the version number did.</span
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
                >Activate</VcButton
              >
              <VcButton
                variant="outline"
                @click="dismiss(v.id)"
                >Dismiss</VcButton
              >
            </div>
          </article>

          <h3 class="sp-section-title">Active</h3>
          <div class="sp-cards" data-tour="rules-active">
            <article
              v-for="v in active"
              :key="v.id"
              class="sp-card"
            >
              <h4>{{ v.title }}</h4>
              <p>{{ v.packId }} {{ v.version }} · {{ v.controlCount }} controls · {{ v.sourceName }}</p>
              <p>activated {{ formatDate(v.activatedDate) }} by {{ v.activatedBy }}</p>
            </article>
          </div>
          <template v-if="rejected.length">
            <h3 class="sp-section-title">Rejected</h3>
            <div
              v-for="v in rejected"
              :key="v.id"
              class="sp-note"
            >
              {{ v.packId }} {{ v.version }} from {{ v.sourceName }}: {{ v.rejectReason }}
            </div>
          </template>
        </template>

        <!-- Sources -->
        <template v-if="tab === 'sources'">
          <div class="sp-actions">
            <VcButton
              v-if="canManage && !editing"
              icon="lucide-plus"
              @click="startNew"
              >Add source</VcButton
            >
          </div>

          <VcCard
            v-if="editing"
            :header="editing.id ? `Edit ${editing.name}` : 'Add a source'"
            icon="lucide-git-branch"
          >
            <div class="sp-form sp-card-body">
              <VcSelect
                v-model="editing.kind"
                label="Kind"
                :options="KINDS"
                option-value="value"
                option-label="label"
                :clearable="false"
              />
              <VcHint>{{ KIND_HINTS[editing.kind] }}</VcHint>
              <VcInput
                v-model="editing.name"
                label="Name"
                placeholder="For example: Virto rules on GitHub"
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
                  label="Folder in the repository (optional)"
                  placeholder="rules"
                />
                <VcInput
                  v-model="editing.ref"
                  label="Branch or tag (optional)"
                  placeholder="main"
                />
              </template>
              <VcInput
                v-if="editing.kind === 'Feed'"
                v-model="editing.ref"
                label="Trusted key id (optional, pins the signing key)"
                placeholder="44374b8b481466d3"
              />
              <VcInput
                v-if="editing.kind === 'GitHubRepository' || editing.kind === 'GitHubAdvisories'"
                v-model="tokenInput"
                type="password"
                :label="editing.hasToken ? 'Token (saved; type to replace)' : 'Token (optional; needed for private repositories and higher rate limits)'"
                placeholder="github_pat_…"
              />
              <VcSwitch
                v-model="editing.autoActivate"
                label="Activate new versions automatically (skips the review)"
              />
              <VcSwitch
                v-model="editing.enabled"
                label="Enabled"
              />
              <div class="sp-actions">
                <VcButton
                  :loading="busy === 'save'"
                  :disabled="!editing.name"
                  @click="saveSource"
                  >Save and check</VcButton
                >
                <VcButton
                  variant="ghost"
                  @click="editing = undefined"
                  >Cancel</VcButton
                >
              </div>
            </div>
          </VcCard>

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
            <p v-if="s.id === 'custom'">Rules written on the Custom rule tab; they become active when another person activates them.</p>
            <p v-else>
              {{ KINDS.find((k) => k.value === s.kind)?.label ?? s.kind }}<template v-if="s.location"> · {{ s.location }}</template
              ><template v-if="s.path"> / {{ s.path }}</template><template v-if="s.ref"> @ {{ s.ref }}</template
              ><template v-if="s.hasToken"> · token saved</template>
            </p>
            <p v-if="s.lastCheckedDate">checked {{ relative(s.lastCheckedDate) }}<template v-if="s.lastStatus">: {{ s.lastStatus }}</template></p>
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
                >Check now</VcButton
              >
              <VcButton
                v-if="!s.isSystem"
                size="sm"
                variant="ghost"
                @click="edit(s)"
                >Edit</VcButton
              >
              <VcButton
                v-if="!s.isSystem"
                size="sm"
                variant="ghost"
                @click="remove(s)"
                >Delete</VcButton
              >
            </div>
          </article>
        </template>

        <!-- Controls -->
        <template v-if="tab === 'controls'">
          <VcInput
            v-model="controlFilter"
            placeholder="Filter by id, title or category"
            clearable
          />
          <div class="sp-scroll">
            <table class="sp-table">
              <thead>
                <tr>
                  <th>Control</th>
                  <th>Category</th>
                  <th>Severity</th>
                  <th>Fix</th>
                  <th>Frameworks</th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="c in filteredControls"
                  :key="c.id"
                >
                  <td>
                    <b>{{ c.id }}</b
                    ><br />{{ c.title }}
                  </td>
                  <td>{{ CATEGORY_LABELS[c.category] ?? c.category }}</td>
                  <td>{{ c.severity }}</td>
                  <td>{{ c.remediation.kind }}</td>
                  <td class="sp-note">{{ c.frameworks.map((f) => `${f.framework} ${f.ref}`).join(", ") }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </template>

        <!-- Custom rule -->
        <template v-if="tab === 'custom'">
          <section class="sp-panel">
            <div class="sp-form">
              <VcInput
                v-model="custom.id"
                label="Rule id"
                placeholder="CUSTOM-001"
              />
              <VcInput
                v-model="custom.title"
                label="Title (the good state)"
                placeholder="No more than 3 administrators"
              />
              <div class="sp-two">
                <VcSelect
                  v-model="custom.category"
                  label="Category"
                  :options="categoryOptions"
                  option-value="value"
                  option-label="label"
                  :clearable="false"
                />
                <VcSelect
                  v-model="custom.severity"
                  label="Severity"
                  :options="['critical', 'high', 'medium', 'low'].map((s) => ({ value: s, label: s }))"
                  option-value="value"
                  option-label="label"
                  :clearable="false"
                />
              </div>
              <VcSelect
                v-model="custom.asset"
                label="Checks"
                :options="ASSETS"
                option-value="value"
                option-label="label"
                :clearable="false"
              />
              <VcTextarea
                v-model="custom.cel"
                label="CEL expression (true when the installation is fine)"
                placeholder="identity.administratorCount <= 3"
                class="sp-mono"
              />
              <VcHint
                >Facts: installation, configuration, identity, sessions, settings.global, modules, packages, apiKeys, oauthApps, oauth, endpoints, data,
                stores, mcp. For a per-item check use <code>item</code>, for example <code>item.ageDays &lt;= 180</code>.</VcHint
              >
              <VcInput
                v-model="custom.guidance"
                label="How to fix (for the owner)"
              />
              <div class="sp-actions">
                <VcButton
                  variant="secondary"
                  icon="lucide-flask-conical"
                  :disabled="!custom.cel"
                  :loading="busy === 'test'"
                  @click="testRule"
                  >Test on this installation</VcButton
                >
                <VcButton
                  icon="lucide-save"
                  :disabled="!custom.id || !custom.title || !custom.cel || !canManage"
                  :loading="busy === 'stage'"
                  @click="stageRule"
                  >Stage for activation</VcButton
                >
              </div>
              <div
                v-if="testResult"
                class="sp-test"
              >
                <p
                  v-if="!testResult.valid"
                  class="sp-late"
                >
                  {{ testResult.error }}
                </p>
                <ul v-else>
                  <li
                    v-for="r in testResult.results"
                    :key="r.asset"
                  >
                    {{ r.asset }}:
                    <VcStatus :variant="r.outcome === 'Pass' || r.outcome === 'true' ? 'success' : r.outcome === 'Fail' || r.outcome === 'false' ? 'danger' : 'warning'">{{
                      r.outcome === "true" ? "Pass" : r.outcome === "false" ? "Fail" : r.outcome
                    }}</VcStatus>
                  </li>
                </ul>
              </div>
              <p class="sp-note">A staged custom rule is activated by another person in Updates.</p>
            </div>
          </section>
        </template>
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
import { notification, usePermissions, usePopup, type IBladeToolbar } from "@vc-shell/framework";
import { VcBlade, VcButton, VcCard, VcContainer, VcHint, VcInput, VcSelect, VcStatus, VcSwitch, VcTextarea } from "@vc-shell/framework/ui";
import { computed, onMounted, ref } from "vue";
import { api, type Control, type RulePackVersion, type RuleSource } from "../api";
import { CATEGORIES, CATEGORY_LABELS, formatDate, relative } from "../format";

defineBlade({ url: "/security-rules", name: "SecurityPostureRules", isWorkspace: true, permissions: ["security-posture:read"] });

const TABS = [
  { id: "updates", label: "Updates" },
  { id: "sources", label: "Sources" },
  { id: "controls", label: "Controls" },
  { id: "custom", label: "Custom rule" },
];

const KINDS = [
  { value: "GitHubRepository", label: "GitHub repository (rule packs)" },
  { value: "GitHubAdvisories", label: "GitHub Advisory Database" },
  { value: "Osv", label: "OSV vulnerabilities" },
  { value: "Kev", label: "CISA Known Exploited Vulnerabilities" },
  { value: "Feed", label: "Signed feed (URL or folder)" },
  { value: "LocalFolder", label: "Folder on the server" },
  { value: "Builtin", label: "Built in" },
];
const KIND_HINTS: Record<string, string> = {
  GitHubRepository: "A repository with index.json listing rule packs (YAML) and OSV advisories. Public, or private with a token that can read contents.",
  GitHubAdvisories: "Known vulnerabilities of the installed NuGet packages, from github.com/advisories.",
  Osv: "Known vulnerabilities of the installed NuGet packages, from api.osv.dev. Leave the address empty for the public service.",
  Kev: "Marks advisories exploited in the wild. Leave the address empty for CISA's catalog.",
  Feed: "A signed feed: root, timestamp, snapshot and targets metadata with ECDSA P-256 signatures. Tampered or expired feeds are refused.",
  LocalFolder: "A folder on the platform server with packs/*.yaml and advisories/osv/*.json. For tests and air-gapped installations.",
  Builtin: "",
};
const ASSETS = [
  { value: "installation", label: "The installation" },
  { value: "store", label: "Each store (item)" },
  { value: "apiKey", label: "Each API key (item)" },
  { value: "oauthApp", label: "Each OAuth app (item)" },
];

const { hasAccess } = usePermissions();
const { showConfirmation } = usePopup();
const canManage = computed(() => hasAccess("security-posture:manage"));

const tab = ref("updates");
const loading = ref(false);
const busy = ref<string>();
const packs = ref<RulePackVersion[]>([]);
const sources = ref<RuleSource[]>([]);
const controls = ref<Control[]>([]);
const controlFilter = ref("");
const editing = ref<RuleSource>();
const tokenInput = ref("");
const custom = ref({ id: "CUSTOM-001", title: "", category: "IdentityAccess", severity: "medium", asset: "installation", cel: "", guidance: "" });
const testResult = ref<{ valid: boolean; error?: string; results: { asset: string; outcome: string }[] }>();

const staged = computed(() => packs.value.filter((p) => p.state === "Staged"));
const active = computed(() => packs.value.filter((p) => p.state === "Active"));
const rejected = computed(() => packs.value.filter((p) => p.state === "Rejected").slice(0, 5));
const subtitle = computed(() => `${active.value.length} active packs · ${controls.value.length} controls · ${sources.value.length} sources`);

const filteredControls = computed(() => {
  const f = controlFilter.value.toLowerCase();
  return controls.value.filter((c) => !f || `${c.id} ${c.title} ${c.category}`.toLowerCase().includes(f));
});

const categoryOptions = CATEGORIES.map((c) => ({ value: c as string, label: CATEGORY_LABELS[c as string] ?? c }));

const needsLocation = computed(() => editing.value && editing.value.kind !== "GitHubAdvisories");
const locationLabel = computed(
  () =>
    ({ GitHubRepository: "Repository (owner/name)", Osv: "Address (optional)", Kev: "Address or file (optional)", Feed: "Feed URL or folder", LocalFolder: "Folder" } as Record<string, string>)[
      editing.value?.kind ?? ""
    ] ?? "Location",
);
const locationPlaceholder = computed(
  () =>
    ({ GitHubRepository: "VirtoCommerce/security-posture-rules", Osv: "https://api.osv.dev", Kev: "", Feed: "https://…/feed/ or C:\\rules\\feeds\\virto-public", LocalFolder: "C:\\rules" } as Record<string, string>)[
      editing.value?.kind ?? ""
    ] ?? "",
);

async function load() {
  loading.value = true;
  try {
    [packs.value, sources.value, controls.value] = await Promise.all([api.packs(), api.sources(), api.controls()]);
  } catch (error) {
    notification.error(`Couldn't load rules: ${(error as Error).message}`);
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

const activate = (id: string) => run(id, () => api.activatePack(id), (v) => `${v.packId} ${v.version} is active; the installation was assessed again.`);
const dismiss = (id: string) => run(id, () => api.dismissPack(id), () => "Dismissed.");
// A source that was never checked isn't a failed one; the custom rules source has nothing to fetch.
function sourceStatus(s: RuleSource): { label: string; variant: "info-dark" | "danger" | "success" | "info" } {
  if (!s.enabled) return { label: "Off", variant: "info-dark" };
  if (s.id === "custom" || s.kind === "Builtin") return { label: "Ready", variant: "success" };
  if (!s.lastCheckedDate) return { label: "Not checked yet", variant: "info" };
  return s.lastCheckSucceeded ? { label: "OK", variant: "success" } : { label: "Check failed", variant: "danger" };
}

const check = (id: string) => run(id, () => api.checkSource(id), (s) => (s.lastCheckSucceeded ? `Checked: ${s.lastStatus}` : `Check failed: ${s.lastStatus}`));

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
    if (checked.lastCheckSucceeded) notification.success(`Saved and checked: ${checked.lastStatus}`);
    else notification.warning(`Saved, but the check failed: ${checked.lastStatus}`);
    await load();
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    busy.value = undefined;
  }
}

async function remove(source: RuleSource) {
  if (!(await showConfirmation(`Delete the source ${source.name} and the packs it brought?`))) return;
  await run("delete", () => api.deleteSource(source.id!), () => "Deleted.");
}

async function testRule() {
  busy.value = "test";
  try {
    testResult.value = await api.testRule(custom.value.cel, custom.value.asset);
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    busy.value = undefined;
  }
}

async function stageRule() {
  await run(
    "stage",
    () =>
      api.saveCustomRule({
        id: custom.value.id,
        title: custom.value.title,
        category: custom.value.category,
        severity: custom.value.severity,
        appliesTo: { asset: custom.value.asset, environments: [] },
        check: { facts: [], cel: custom.value.cel },
        remediation: { kind: "guided", guidance: custom.value.guidance },
      }),
    (v) => `Staged as custom-rules ${v.version}; another person activates it in Updates.`,
  );
}

const toolbar = computed<IBladeToolbar[]>(() => [{ id: "refresh", title: "Refresh", icon: "lucide-refresh-cw", clickHandler: load }]);

onMounted(load);
</script>

<style lang="scss">
@use "../styles/shared";

.sp-card-body {
  padding: 4px 16px 16px;
}

.sp-pack-diff {
  display: flex;
  flex-direction: column;
  gap: 4px;
  font-size: 13px;

  code {
    font-size: 12px;
  }

  &__score {
    font-size: 15px;
  }
}

.sp-source__header {
  display: flex;
  justify-content: space-between;
  gap: 8px;
  align-items: center;
}

.sp-two {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;

  @media (max-width: 520px) {
    grid-template-columns: minmax(0, 1fr);
  }
}

.sp-mono textarea {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
}

.sp-test ul {
  margin: 0;
  padding-inline-start: 18px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.sp-late {
  color: var(--color-danger-600, #ed2020);
}
</style>
