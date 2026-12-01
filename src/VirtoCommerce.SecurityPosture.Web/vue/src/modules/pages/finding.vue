<template>
  <VcBlade
    :title="details?.finding.title ?? t('SECURITY_POSTURE.FINDING.TITLE')"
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
          <VcStatus :variant="severityVariant(f.severity)">{{ severityLabel(f.severity) }}</VcStatus>
          <VcStatus :variant="stateVariant(f.state)">{{ STATE_LABELS[f.state] ?? f.state }}</VcStatus>
          <VcStatus
            v-if="f.exploited"
            variant="danger"
            >{{ t("SECURITY_POSTURE.FINDING.EXPLOITED") }}</VcStatus
          >
          <VcStatus
            v-if="f.regressionCount"
            variant="light-danger"
            >{{ t("SECURITY_POSTURE.FINDING.REGRESSED_TIMES", { count: f.regressionCount }) }}</VcStatus
          >
          <span class="sp-note">{{ t("SECURITY_POSTURE.FINDING.POINTS_WHEN_FIXED", { points: details.points }) }}</span>
        </div>

        <p class="sp-note">
          <template v-if="f.isOpen">
            {{ f.ownerName ? t("SECURITY_POSTURE.FINDING.OWNER_NAMED", { owner: f.ownerName }) : t("SECURITY_POSTURE.FINDING.NO_OWNER") }} ·
            <span :class="{ 'sp-late': f.isPastDue }">{{ dueText }}</span> ·
          </template>
          {{ t("SECURITY_POSTURE.FINDING.SEEN", { first: formatDate(f.firstSeenDate), last: relative(f.lastSeenDate) }) }}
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
            >{{ t("SECURITY_POSTURE.FINDING.REQUEST_FIX") }}</VcButton
          >
          <VcButton
            v-if="canRemediate && !isMine"
            variant="secondary"
            icon="lucide-user-check"
            :loading="busy"
            @click="assignToMe"
            >{{ t("SECURITY_POSTURE.FINDING.ASSIGN_TO_ME") }}</VcButton
          >
          <VcButton
            v-if="canRemediate"
            variant="outline"
            icon="lucide-users"
            @click="panel = 'assign'"
            >{{ t("SECURITY_POSTURE.FINDING.ASSIGN_ELLIPSIS") }}</VcButton
          >
          <VcButton
            v-if="canAcceptRisk && f.state !== 'FixProposed'"
            variant="outline"
            icon="lucide-shield-alert"
            @click="openRisk"
            >{{ t("SECURITY_POSTURE.FINDING.ACCEPT_RISK_ELLIPSIS") }}</VcButton
          >
        </div>

        <!-- Request fix: preview of the change, then submit -->
        <VcCard
          v-if="panel === 'fix' && preview"
          :header="t('SECURITY_POSTURE.FINDING.REQUEST_THIS_FIX')"
          icon="lucide-wand-sparkles"
        >
          <div class="sp-form sp-card-body">
            <div class="sp-diff">
              <span class="sp-diff__from">{{ preview.beforeValue }}</span>
              <span aria-hidden="true">→</span>
              <span class="sp-diff__to">{{ preview.afterValue }}</span>
            </div>
            <dl class="sp-kv">
              <dt>{{ t("SECURITY_POSTURE.FINDING.CHANGES") }}</dt>
              <dd>{{ preview.targetName }}<template v-if="preview.targetObjectType"> ({{ preview.targetObjectType }} {{ preview.targetObjectId }})</template></dd>
              <dt>{{ t("SECURITY_POSTURE.FINDING.AFFECTS") }}</dt>
              <dd>{{ preview.blastRadius }}</dd>
              <template v-if="preview.risk">
                <dt>{{ t("SECURITY_POSTURE.FINDING.RISK") }}</dt>
                <dd>{{ preview.risk }}</dd>
              </template>
            </dl>
            <VcInput
              v-model="reason"
              :label="t('SECURITY_POSTURE.FINDING.APPROVER_NOTE')"
              :placeholder="t('SECURITY_POSTURE.FINDING.APPROVER_NOTE_PLACEHOLDER')"
            />
            <p class="sp-note">{{ t("SECURITY_POSTURE.FINDING.FIX_NOTE") }}</p>
            <div class="sp-actions">
              <VcButton
                :loading="busy"
                @click="submitFix"
                >{{ t("SECURITY_POSTURE.FINDING.SUBMIT_REQUEST") }}</VcButton
              >
              <VcButton
                variant="ghost"
                @click="panel = undefined"
                >{{ t("SECURITY_POSTURE.FINDING.CANCEL") }}</VcButton
              >
            </div>
          </div>
        </VcCard>

        <!-- Assign -->
        <VcCard
          v-if="panel === 'assign'"
          :header="t('SECURITY_POSTURE.FINDING.ASSIGN')"
          icon="lucide-users"
        >
          <div class="sp-form sp-card-body">
            <VcSelect
              v-model="ownerId"
              :label="t('SECURITY_POSTURE.FINDING.OWNER')"
              :options="ownerOptions"
              option-value="id"
              option-label="userName"
              :placeholder="t('SECURITY_POSTURE.FINDING.OWNER_PLACEHOLDER')"
              searchable
            />
            <VcInput
              v-model="dueInput"
              type="date"
              :label="t('SECURITY_POSTURE.FINDING.DUE_DATE')"
            />
            <div class="sp-actions">
              <VcButton
                :disabled="!ownerId"
                :loading="busy"
                @click="assign"
                >{{ t("SECURITY_POSTURE.FINDING.SAVE") }}</VcButton
              >
              <VcButton
                variant="ghost"
                @click="panel = undefined"
                >{{ t("SECURITY_POSTURE.FINDING.CANCEL") }}</VcButton
              >
            </div>
          </div>
        </VcCard>

        <!-- Accept risk -->
        <VcCard
          v-if="panel === 'risk'"
          :header="t('SECURITY_POSTURE.FINDING.ACCEPT_RISK')"
          icon="lucide-shield-alert"
        >
          <div class="sp-form sp-card-body">
            <VcTextarea
              v-model="riskReason"
              :label="t('SECURITY_POSTURE.FINDING.RISK_REASON')"
              :placeholder="t('SECURITY_POSTURE.FINDING.RISK_REASON_PLACEHOLDER')"
            />
            <VcInput
              v-model="riskCompensating"
              :label="t('SECURITY_POSTURE.FINDING.RISK_COMPENSATING')"
              :placeholder="t('SECURITY_POSTURE.FINDING.RISK_COMPENSATING_PLACEHOLDER')"
            />
            <VcInput
              v-model="riskUntil"
              type="date"
              :label="t('SECURITY_POSTURE.FINDING.RISK_UNTIL')"
            />
            <p class="sp-note">{{ t("SECURITY_POSTURE.FINDING.RISK_NOTE") }}</p>
            <div class="sp-actions">
              <VcButton
                :disabled="!riskReason || !riskUntil"
                :loading="busy"
                @click="submitRisk"
                >{{ t("SECURITY_POSTURE.FINDING.SUBMIT") }}</VcButton
              >
              <VcButton
                variant="ghost"
                @click="panel = undefined"
                >{{ t("SECURITY_POSTURE.FINDING.CANCEL") }}</VcButton
              >
            </div>
          </div>
        </VcCard>

        <section class="sp-panel" data-tour="finding-why">
          <template v-if="whyItMatters">
            <h3 class="sp-section-title">{{ t("SECURITY_POSTURE.FINDING.WHY_IT_MATTERS") }}</h3>
            <p class="sp-text">{{ whyItMatters }}</p>
          </template>
          <template v-if="details.control?.remediation">
            <h3 class="sp-section-title">{{ t("SECURITY_POSTURE.FINDING.HOW_TO_FIX") }}</h3>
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
            v-if="safeUrl(f.externalUrl)"
            class="sp-link"
            :href="safeUrl(f.externalUrl)"
            target="_blank"
            rel="noopener"
            >{{ f.externalKey }} ↗</a
          >
          <span
            v-else-if="f.externalUrl"
            class="sp-note"
            >{{ f.externalKey }}</span
          >
        </section>

        <section
          v-if="details.advisories.length"
          class="sp-panel"
        >
          <h3 class="sp-section-title">{{ t("SECURITY_POSTURE.FINDING.ADVISORIES") }}</h3>
          <div
            v-for="a in details.advisories"
            :key="a.id"
            class="sp-advisory"
          >
            <b>{{ a.id }}</b> · {{ a.summary }}
            <span class="sp-note">{{ t("SECURITY_POSTURE.FINDING.FIXED_IN", { version: a.fixed ?? t("SECURITY_POSTURE.FINDING.NO_FIXED_VERSION") }) }}{{ a.exploited ? ` · ${t("SECURITY_POSTURE.FINDING.EXPLOITED_LOWER")}` : "" }}</span>
            <a
              v-if="safeUrl(a.url)"
              class="sp-link"
              :href="safeUrl(a.url)"
              target="_blank"
              rel="noopener"
              >{{ t("SECURITY_POSTURE.FINDING.DETAILS") }}</a
            >
            <span
              v-else-if="a.url"
              class="sp-note"
              >{{ a.url }}</span
            >
          </div>
        </section>

        <section
          v-if="evidence.length"
          class="sp-panel"
        >
          <h3 class="sp-section-title">{{ t("SECURITY_POSTURE.FINDING.EVIDENCE") }}</h3>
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
          <h3 class="sp-section-title">{{ t("SECURITY_POSTURE.FINDING.REQUESTS") }}</h3>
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
              >{{ c.targetName }}: {{ c.beforeValue }} → {{ c.afterValue }} · {{ t("SECURITY_POSTURE.FINDING.REQUESTED_BY", { by: c.requestedBy, via: c.requestedVia }) }}<template v-if="c.approvedBy">
                · {{ t("SECURITY_POSTURE.FINDING.DECIDED_BY", { by: c.approvedBy }) }}</template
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
              >{{ t("SECURITY_POSTURE.FINDING.ROLL_BACK") }}</VcButton
            >
          </div>
          <div
            v-for="r in details.riskAcceptances"
            :key="r.id"
            class="sp-request"
          >
            <div class="sp-request__line">
              <b>{{ t("SECURITY_POSTURE.FINDING.RISK_ACCEPTANCE") }}</b>
              <VcStatus :variant="changeVariant(r.state)">{{ STATE_LABELS[r.state] ?? r.state }}</VcStatus>
            </div>
            <span class="sp-note">{{ t("SECURITY_POSTURE.FINDING.RISK_ACCEPTANCE_LINE", { date: formatDate(r.expiresDate), reason: r.reason, by: r.requestedBy }) }}</span>
          </div>
        </section>

        <section class="sp-panel">
          <h3 class="sp-section-title">{{ t("SECURITY_POSTURE.FINDING.HISTORY") }}</h3>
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
          {{ t("SECURITY_POSTURE.FINDING.LOAD_ERROR", { error: loadError }) }}
          <button
            type="button"
            class="sp-link"
            @click="load"
          >
            {{ t("SECURITY_POSTURE.OVERVIEW.TRY_AGAIN") }}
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
import { t } from "../i18n";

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
  if (days === undefined) return t("SECURITY_POSTURE.FINDING.NO_DUE_DATE");
  if (days < 0) return t("SECURITY_POSTURE.FINDING.DAYS_LATE", { days: -days });
  return t("SECURITY_POSTURE.FINDING.DUE_IN", { days, date: formatDate(f.value.dueDate) });
});

const SEVERITY_KEYS: Record<string, string> = {
  Critical: "SECURITY_POSTURE.FINDING_LIST.SEVERITY_CRITICAL",
  High: "SECURITY_POSTURE.FINDING_LIST.SEVERITY_HIGH",
  Medium: "SECURITY_POSTURE.FINDING_LIST.SEVERITY_MEDIUM",
  Low: "SECURITY_POSTURE.FINDING_LIST.SEVERITY_LOW",
};
const severityLabel = (severity: string) => (SEVERITY_KEYS[severity] ? t(SEVERITY_KEYS[severity]) : severity);

const evidence = computed(() => Object.entries(details.value?.finding.evidence ?? {}).filter(([k]) => !k.startsWith("advisory.")));

const fixLabel = computed(
  () =>
    ({ automatic: t("SECURITY_POSTURE.FINDING.FIX_AUTOMATIC"), guided: t("SECURITY_POSTURE.FINDING.FIX_GUIDED"), hosting: t("SECURITY_POSTURE.FINDING.FIX_HOSTING") })[details.value?.control?.remediation.kind ?? "guided"] ??
    t("SECURITY_POSTURE.FINDING.FIX_GUIDED"),
);
/** Imported findings and feeds bring their own links: only http(s) ones become links, never javascript: or data:. */
function safeUrl(url?: string): string | undefined {
  return url && /^https?:\/\//i.test(url.trim()) ? url.trim() : undefined;
}

const FIX_VARIANTS: Record<string, "success" | "info-dark"> = { automatic: "success", hosting: "info-dark" };
const fixVariant = computed(() => FIX_VARIANTS[details.value?.control?.remediation.kind ?? ""] ?? "info");

const EVENT_LABELS: Record<string, string> = {
  Opened: "SECURITY_POSTURE.FINDING.EVENT_OPENED",
  Regressed: "SECURITY_POSTURE.FINDING.EVENT_REGRESSED",
  Resolved: "SECURITY_POSTURE.FINDING.EVENT_RESOLVED",
  Assigned: "SECURITY_POSTURE.FINDING.EVENT_ASSIGNED",
  FixProposed: "SECURITY_POSTURE.FINDING.EVENT_FIX_PROPOSED",
  FixApplied: "SECURITY_POSTURE.FINDING.EVENT_FIX_APPLIED",
  FixFailed: "SECURITY_POSTURE.FINDING.EVENT_FIX_FAILED",
  FixRejected: "SECURITY_POSTURE.FINDING.EVENT_FIX_REJECTED",
  FixRolledBack: "SECURITY_POSTURE.FINDING.EVENT_FIX_ROLLED_BACK",
  VerifyFailed: "SECURITY_POSTURE.FINDING.EVENT_VERIFY_FAILED",
  RiskAcceptanceRequested: "SECURITY_POSTURE.FINDING.EVENT_RISK_ACCEPTANCE_REQUESTED",
  RiskAccepted: "SECURITY_POSTURE.FINDING.EVENT_RISK_ACCEPTED",
  RiskAcceptanceRejected: "SECURITY_POSTURE.FINDING.EVENT_RISK_ACCEPTANCE_REJECTED",
  MarkedFalsePositive: "SECURITY_POSTURE.FINDING.EVENT_MARKED_FALSE_POSITIVE",
  Reopened: "SECURITY_POSTURE.FINDING.EVENT_REOPENED",
  FalsePositiveExpired: "SECURITY_POSTURE.FINDING.EVENT_FALSE_POSITIVE_EXPIRED",
  Imported: "SECURITY_POSTURE.FINDING.EVENT_IMPORTED",
};
const eventLabel = (type: string) => (EVENT_LABELS[type] ? t(EVENT_LABELS[type]) : type);

function dotClass(e: FindingEvent) {
  if (e.type === "Regressed" || e.type === "Opened" || e.type === "FixFailed" || e.type === "FalsePositiveExpired") return "sp-timeline__dot--bad";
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
    await afterChange(t("SECURITY_POSTURE.FINDING.SENT_FOR_APPROVAL", { number: change.number }));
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
    await afterChange(t("SECURITY_POSTURE.FINDING.ASSIGNED_TO_YOU"));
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
    await afterChange(t("SECURITY_POSTURE.FINDING.ASSIGNED_TO", { user: owner?.userName }));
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
    await afterChange(t("SECURITY_POSTURE.FINDING.RISK_SENT"));
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    busy.value = false;
  }
}

async function rollback(id: string) {
  try {
    const c = await api.rollbackChange(id);
    await afterChange(t("SECURITY_POSTURE.FINDING.ROLLED_BACK", { number: c.number }));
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
  { id: "refresh", title: t("SECURITY_POSTURE.OVERVIEW.REFRESH"), icon: "lucide-refresh-cw", clickHandler: load },
  {
    id: "false-positive",
    title: t("SECURITY_POSTURE.FINDING.FALSE_POSITIVE"),
    icon: "lucide-circle-slash",
    // an approver's decision, not the requester's; it expires after 180 days
    isVisible: !!details.value?.finding.isOpen && canApprove.value,
    clickHandler: async () => {
      await api.falsePositive(f.value.id);
      await afterChange(t("SECURITY_POSTURE.FINDING.MARKED_FALSE_POSITIVE"));
    },
  },
  {
    id: "reopen",
    title: t("SECURITY_POSTURE.FINDING.REOPEN"),
    icon: "lucide-rotate-ccw",
    isVisible: !!details.value && !details.value.finding.isOpen && canRemediate.value,
    clickHandler: async () => {
      await api.reopen(f.value.id);
      await afterChange(t("SECURITY_POSTURE.FINDING.REOPENED"));
    },
  },
  { id: "close", title: t("SECURITY_POSTURE.FINDING.CLOSE"), icon: "lucide-x", clickHandler: () => closeSelf() },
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
