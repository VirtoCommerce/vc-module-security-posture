<template>
  <VcBlade
    :title="details?.finding.title ?? 'Finding'"
    :subtitle="details ? `${details.finding.controlId} · ${details.finding.assetName}` : ''"
    :toolbar-items="toolbar"
    :loading="loading"
    width="45%"
  >
    <VcContainer>
      <div
        v-if="details"
        class="sp-page"
      >
        <div class="sp-actions" data-tour="finding-status">
          <VcStatus :variant="severityVariant(f.severity)">{{ f.severity }}</VcStatus>
          <VcStatus :variant="stateVariant(f.state)">{{ STATE_LABELS[f.state] ?? f.state }}</VcStatus>
          <VcStatus
            v-if="f.exploited"
            variant="danger"
            >Exploited in the wild</VcStatus
          >
          <VcStatus
            v-if="f.regressionCount"
            variant="light-danger"
            >Regressed {{ f.regressionCount }}×</VcStatus
          >
          <span class="sp-note">+{{ details.points }} points when fixed</span>
        </div>

        <p class="sp-note">
          <template v-if="f.isOpen">
            {{ f.ownerName ? `Owner ${f.ownerName}` : "No owner" }} ·
            <span :class="{ 'sp-late': f.isPastDue }">{{ dueText }}</span> ·
          </template>
          first seen {{ formatDate(f.firstSeenDate) }}, last checked {{ relative(f.lastSeenDate) }}
        </p>

        <!-- Primary actions: what the officer most often does next -->
        <div
          v-if="f.isOpen && !panel"
          class="sp-actions" data-tour="finding-actions"
        >
          <VcButton
            v-if="details.canAutoFix && canRemediate"
            icon="lucide-wand-sparkles"
            @click="openFix"
            >Request fix</VcButton
          >
          <VcButton
            v-if="canRemediate && !isMine"
            variant="secondary"
            icon="lucide-user-check"
            :loading="busy"
            @click="assignToMe"
            >Assign to me</VcButton
          >
          <VcButton
            v-if="canRemediate"
            variant="outline"
            icon="lucide-users"
            @click="panel = 'assign'"
            >Assign…</VcButton
          >
          <VcButton
            v-if="canAcceptRisk && f.state !== 'FixProposed'"
            variant="outline"
            icon="lucide-shield-alert"
            @click="openRisk"
            >Accept risk…</VcButton
          >
        </div>

        <!-- Request fix: preview of the change, then submit -->
        <VcCard
          v-if="panel === 'fix' && preview"
          header="Request this fix"
          icon="lucide-wand-sparkles"
        >
          <div class="sp-form sp-card-body">
            <div class="sp-diff">
              <span class="sp-diff__from">{{ preview.beforeValue }}</span>
              <span aria-hidden="true">→</span>
              <span class="sp-diff__to">{{ preview.afterValue }}</span>
            </div>
            <dl class="sp-kv">
              <dt>Changes</dt>
              <dd>{{ preview.targetName }}<template v-if="preview.targetObjectType"> ({{ preview.targetObjectType }} {{ preview.targetObjectId }})</template></dd>
              <dt>Affects</dt>
              <dd>{{ preview.blastRadius }}</dd>
              <template v-if="preview.risk">
                <dt>Risk</dt>
                <dd>{{ preview.risk }}</dd>
              </template>
            </dl>
            <VcInput
              v-model="reason"
              label="Note for the approver (optional)"
              placeholder="Why now"
            />
            <p class="sp-note">Nothing changes until another person with the approve permission approves it. It's then applied and verified.</p>
            <div class="sp-actions">
              <VcButton
                :loading="busy"
                @click="submitFix"
                >Submit request</VcButton
              >
              <VcButton
                variant="ghost"
                @click="panel = undefined"
                >Cancel</VcButton
              >
            </div>
          </div>
        </VcCard>

        <!-- Assign -->
        <VcCard
          v-if="panel === 'assign'"
          header="Assign"
          icon="lucide-users"
        >
          <div class="sp-form sp-card-body">
            <VcSelect
              v-model="ownerId"
              label="Owner"
              :options="ownerOptions"
              option-value="id"
              option-label="userName"
              placeholder="Choose a Backoffice user"
              searchable
            />
            <VcInput
              v-model="dueInput"
              type="date"
              label="Due date"
            />
            <div class="sp-actions">
              <VcButton
                :disabled="!ownerId"
                :loading="busy"
                @click="assign"
                >Save</VcButton
              >
              <VcButton
                variant="ghost"
                @click="panel = undefined"
                >Cancel</VcButton
              >
            </div>
          </div>
        </VcCard>

        <!-- Accept risk -->
        <VcCard
          v-if="panel === 'risk'"
          header="Accept the risk"
          icon="lucide-shield-alert"
        >
          <div class="sp-form sp-card-body">
            <VcTextarea
              v-model="riskReason"
              label="Why the risk is acceptable for now"
              placeholder="For example: the vendor ships the fix next month"
            />
            <VcInput
              v-model="riskCompensating"
              label="What reduces the risk meanwhile (optional)"
              placeholder="For example: IP allowlist on the WAF"
            />
            <VcInput
              v-model="riskUntil"
              type="date"
              label="Until (at most 90 days)"
            />
            <p class="sp-note">Another person approves it. When it expires the finding opens again.</p>
            <div class="sp-actions">
              <VcButton
                :disabled="!riskReason || !riskUntil"
                :loading="busy"
                @click="submitRisk"
                >Submit</VcButton
              >
              <VcButton
                variant="ghost"
                @click="panel = undefined"
                >Cancel</VcButton
              >
            </div>
          </div>
        </VcCard>

        <section class="sp-panel" data-tour="finding-why">
          <template v-if="whyItMatters">
            <h3 class="sp-section-title">Why it matters</h3>
            <p class="sp-text">{{ whyItMatters }}</p>
          </template>
          <template v-if="details.control?.remediation">
            <h3 class="sp-section-title">How to fix</h3>
            <p class="sp-text">
              <VcStatus :variant="fixVariant">{{ fixLabel }}</VcStatus>
              {{ details.control.remediation.guidance }}
            </p>
          </template>
          <div
            v-if="f.frameworks.length"
            class="sp-actions"
          >
            <span
              v-for="fw in f.frameworks"
              :key="fw.framework + fw.ref"
              class="sp-tag"
              >{{ fw.framework }} {{ fw.ref }}</span
            >
          </div>
          <a
            v-if="f.externalUrl"
            class="sp-link"
            :href="f.externalUrl"
            target="_blank"
            rel="noopener"
            >{{ f.externalKey }} ↗</a
          >
        </section>

        <section
          v-if="details.advisories.length"
          class="sp-panel"
        >
          <h3 class="sp-section-title">Advisories</h3>
          <div
            v-for="a in details.advisories"
            :key="a.id"
            class="sp-advisory"
          >
            <b>{{ a.id }}</b> · {{ a.summary }}
            <span class="sp-note">fixed in {{ a.fixed ?? "no fixed version yet" }}{{ a.exploited ? " · exploited in the wild" : "" }}</span>
            <a
              v-if="a.url"
              class="sp-link"
              :href="a.url"
              target="_blank"
              rel="noopener"
              >Details ↗</a
            >
          </div>
        </section>

        <section
          v-if="evidence.length"
          class="sp-panel"
        >
          <h3 class="sp-section-title">What the check saw</h3>
          <dl class="sp-kv">
            <template
              v-for="[k, v] in evidence"
              :key="k"
            >
              <dt>{{ evidenceLabel(k) }}</dt>
              <dd>{{ evidenceValue(v) }}</dd>
            </template>
          </dl>
        </section>

        <section
          v-if="details.changes.length || details.riskAcceptances.length"
          class="sp-panel"
        >
          <h3 class="sp-section-title">Requests</h3>
          <div
            v-for="c in details.changes"
            :key="c.id"
            class="sp-request"
          >
            <div class="sp-request__line">
              <b>{{ c.number }}</b>
              <VcStatus :variant="changeVariant(c.state)">{{ STATE_LABELS[c.state] ?? c.state }}</VcStatus>
            </div>
            <span class="sp-note"
              >{{ c.targetName }}: {{ c.beforeValue }} → {{ c.afterValue }} · requested by {{ c.requestedBy }} via {{ c.requestedVia }}<template v-if="c.approvedBy">
                · decided by {{ c.approvedBy }}</template
              ></span
            >
            <span
              v-if="c.error"
              class="sp-late"
              >{{ c.error }}</span
            >
            <VcButton
              v-if="(c.state === 'Applied' || c.state === 'Verified') && canApprove"
              size="sm"
              variant="outline"
              icon="lucide-undo-2"
              @click="rollback(c.id)"
              >Roll back</VcButton
            >
          </div>
          <div
            v-for="r in details.riskAcceptances"
            :key="r.id"
            class="sp-request"
          >
            <div class="sp-request__line">
              <b>Risk acceptance</b>
              <VcStatus :variant="changeVariant(r.state)">{{ STATE_LABELS[r.state] ?? r.state }}</VcStatus>
            </div>
            <span class="sp-note">until {{ formatDate(r.expiresDate) }} · {{ r.reason }} · by {{ r.requestedBy }}</span>
          </div>
        </section>

        <section class="sp-panel">
          <h3 class="sp-section-title">History</h3>
          <ul class="sp-timeline" data-tour="finding-history">
            <li
              v-for="e in details.events"
              :key="e.id"
            >
              <span
                class="sp-timeline__dot"
                :class="dotClass(e)"
              ></span>
              <div>
                <div>{{ eventLabel(e.type) }}<template v-if="e.comment"> — {{ e.comment }}</template></div>
                <div class="sp-timeline__meta">
                  {{ formatDateTime(e.createdDate) }} · {{ e.actor }}<template v-if="e.client"> · {{ e.client }}</template>
                </div>
              </div>
            </li>
          </ul>
        </section>
      </div>
      <div
        v-else-if="loadError"
        class="sp-page"
      >
        <VcBanner
          variant="danger"
          icon="lucide-circle-alert"
        >
          Couldn't load the finding: {{ loadError }}
          <button
            type="button"
            class="sp-link"
            @click="load"
          >
            Try again
          </button>
        </VcBanner>
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
import { notification, useBlade, usePermissions, useUser, type IBladeToolbar } from "@vc-shell/framework";
import { VcBanner, VcBlade, VcButton, VcCard, VcContainer, VcInput, VcSelect, VcStatus, VcTextarea } from "@vc-shell/framework/ui";
import { computed, ref, watch } from "vue";
import { api, type ChangeRequest, type FindingDetails, type FindingEvent } from "../api";
import {
  changeVariant,
  daysUntil,
  evidenceLabel,
  evidenceValue,
  formatDate,
  formatDateTime,
  relative,
  severityVariant,
  STATE_LABELS,
  stateVariant,
} from "../format";

defineBlade({ url: "/security-finding", name: "SecurityPostureFinding", permissions: ["security-posture:read"] });

const { param, callParent, closeSelf } = useBlade();
const { hasAccess } = usePermissions();
const { user } = useUser();

const details = ref<FindingDetails>();
const loading = ref(false);
const busy = ref(false);
const panel = ref<"fix" | "assign" | "risk">();
const preview = ref<ChangeRequest>();
const reason = ref("");
const ownerId = ref<string>();
const dueInput = ref<string>("");
const riskReason = ref("");
const riskCompensating = ref("");
const riskUntil = ref("");
const ownerOptions = ref<{ id: string; userName: string }[]>([]);

const f = computed(() => details.value!.finding);
// The reason behind the control; nothing when the only text available would repeat the title.
const whyItMatters = computed(() => {
  const text = details.value?.control?.description || details.value?.finding.detail;
  return text && text !== details.value?.finding.title ? text : undefined;
});
const canRemediate = computed(() => hasAccess("security-posture:remediate"));
const canAcceptRisk = computed(() => hasAccess("security-posture:accept-risk"));
const canApprove = computed(() => hasAccess("security-posture:approve"));
const isMine = computed(() => !!f.value.ownerName && f.value.ownerName === user.value?.userName);

const dueText = computed(() => {
  const days = daysUntil(f.value.dueDate);
  if (days === undefined) return "no due date";
  if (days < 0) return `${-days} days late`;
  return `due in ${days} days (${formatDate(f.value.dueDate)})`;
});

const evidence = computed(() => Object.entries(details.value?.finding.evidence ?? {}).filter(([k]) => !k.startsWith("advisory.")));

const fixLabel = computed(
  () => ({ automatic: "Automatic fix", guided: "Guided fix", hosting: "Hosting setting" })[details.value?.control?.remediation.kind ?? "guided"] ?? "Guided fix",
);
const fixVariant = computed(() => (details.value?.control?.remediation.kind === "automatic" ? "success" : details.value?.control?.remediation.kind === "hosting" ? "info-dark" : "info"));

const EVENT_LABELS: Record<string, string> = {
  Opened: "Opened",
  Regressed: "Regressed",
  Resolved: "Resolved",
  Assigned: "Assigned",
  FixProposed: "Fix requested",
  FixApplied: "Fix approved and applied",
  FixFailed: "Fix failed",
  FixRejected: "Fix rejected",
  FixRolledBack: "Fix rolled back",
  VerifyFailed: "Still failing after the fix",
  RiskAcceptanceRequested: "Risk acceptance requested",
  RiskAccepted: "Risk accepted",
  RiskAcceptanceRejected: "Risk acceptance rejected",
  MarkedFalsePositive: "Marked false positive",
  Reopened: "Reopened",
  Imported: "Imported",
};
const eventLabel = (type: string) => EVENT_LABELS[type] ?? type;

function dotClass(e: FindingEvent) {
  if (e.type === "Regressed" || e.type === "Opened" || e.type === "FixFailed") return "sp-timeline__dot--bad";
  if (e.type === "Resolved" || e.type === "FixApplied" || e.type === "RiskAccepted") return "sp-timeline__dot--good";
  if (e.actorType === "Agent") return "sp-timeline__dot--agent";
  if (e.actorType === "System") return "sp-timeline__dot--system";
  return "";
}

const loadError = ref<string>();

async function load() {
  if (!param.value) return;
  loading.value = true;
  loadError.value = undefined;
  try {
    details.value = await api.finding(param.value as string);
  } catch (error) {
    loadError.value = (error as Error).message;
  } finally {
    loading.value = false;
  }
}

async function afterChange(message: string) {
  notification.success(message);
  panel.value = undefined;
  await load();
  callParent("reload");
}

async function openFix() {
  busy.value = true;
  try {
    preview.value = await api.fixPreview(f.value.id);
    panel.value = "fix";
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    busy.value = false;
  }
}

async function submitFix() {
  busy.value = true;
  try {
    const change = await api.proposeFix(f.value.id, reason.value || undefined);
    await afterChange(`${change.number} sent for approval.`);
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    busy.value = false;
  }
}

async function assignToMe() {
  busy.value = true;
  try {
    await api.assign(f.value.id, { ownerId: user.value?.id, ownerName: user.value?.userName });
    await afterChange("Assigned to you.");
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    busy.value = false;
  }
}

async function assign() {
  const owner = ownerOptions.value.find((o) => o.id === ownerId.value);
  busy.value = true;
  try {
    await api.assign(f.value.id, { ownerId: owner?.id, ownerName: owner?.userName, dueDate: dueInput.value ? new Date(dueInput.value).toISOString() : undefined });
    await afterChange(`Assigned to ${owner?.userName}.`);
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    busy.value = false;
  }
}

function openRisk() {
  const until = new Date(Date.now() + 30 * 86_400_000);
  riskUntil.value = until.toISOString().slice(0, 10);
  panel.value = "risk";
}

async function submitRisk() {
  busy.value = true;
  try {
    await api.requestRisk({
      findingId: f.value.id,
      reason: riskReason.value,
      compensatingControl: riskCompensating.value || undefined,
      // the end of the chosen day where the person is, so the date shown back is the one they picked
      expiresDate: new Date(`${riskUntil.value}T23:59:00`).toISOString(),
    });
    await afterChange("Risk acceptance sent for approval.");
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    busy.value = false;
  }
}

async function rollback(id: string) {
  try {
    const c = await api.rollbackChange(id);
    await afterChange(`${c.number} rolled back.`);
  } catch (error) {
    notification.error((error as Error).message);
  }
}

watch(panel, async (value) => {
  if (value === "assign" && !ownerOptions.value.length) {
    ownerOptions.value = await api.owners().catch(() => []);
  }
});

const toolbar = computed<IBladeToolbar[]>(() => [
  { id: "refresh", title: "Refresh", icon: "lucide-refresh-cw", clickHandler: load },
  {
    id: "false-positive",
    title: "False positive",
    icon: "lucide-circle-slash",
    isVisible: !!details.value?.finding.isOpen && canRemediate.value,
    clickHandler: async () => {
      await api.falsePositive(f.value.id);
      await afterChange("Marked as a false positive.");
    },
  },
  {
    id: "reopen",
    title: "Reopen",
    icon: "lucide-rotate-ccw",
    isVisible: !!details.value && !details.value.finding.isOpen && canRemediate.value,
    clickHandler: async () => {
      await api.reopen(f.value.id);
      await afterChange("Reopened.");
    },
  },
  { id: "close", title: "Close", icon: "lucide-x", clickHandler: () => closeSelf() },
]);

watch(param, load, { immediate: true });
</script>

<style lang="scss">
@use "../styles/shared";

.sp-card-body {
  padding: 4px 16px 16px;
}

.sp-text {
  margin: 0;
  font-size: 14px;
  line-height: 1.5;
  color: var(--fg-1, #404040);
}

.sp-late {
  color: var(--color-danger-600, #ed2020);
  font-weight: 600;
}

.sp-tag {
  font-size: 12px;
  padding: 2px 8px;
  border-radius: 6px;
  background: var(--bg-muted, #f5f5f5);
  color: var(--fg-1, #404040);
  border: 1px solid var(--border-default, #ebebeb);
}

.sp-advisory {
  display: flex;
  flex-direction: column;
  gap: 2px;
  font-size: 13px;
}

.sp-request {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 8px 0;
  border-bottom: 1px solid var(--border-default, #ebebeb);
  align-items: flex-start;

  &:last-child {
    border-bottom: 0;
  }

  &__line {
    display: flex;
    gap: 8px;
    align-items: center;
  }
}
</style>
