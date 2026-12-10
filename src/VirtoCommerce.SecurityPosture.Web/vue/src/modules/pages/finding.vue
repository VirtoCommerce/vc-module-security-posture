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
        </div>

        <!-- How to fix comes first: what to do, and the buttons to do it -->
        <section
          v-if="details.control?.remediation && (f.isOpen || !panel)"
          class="sp-finding__fix"
          :class="{ 'sp-finding__fix--open': f.isOpen }"
          data-tour="finding-actions"
        >
          <h3 class="sp-section-title">
            {{ t("SECURITY_POSTURE.FINDING.HOW_TO_FIX") }}<span class="sp-finding__fix-kind"> · {{ fixLabel }}</span>
          </h3>
          <!-- the pack's general guidance; a vulnerable package has its own plan below instead -->
          <p
            v-if="!(plan && f.isOpen)"
            class="sp-text"
          >
            {{ details.control.remediation.guidance }}
          </p>

          <!-- a vulnerable package: what to update to which release, who does it, and the advisory that says so -->
          <div
            v-if="plan && f.isOpen"
            class="sp-plan"
            :class="`is-${plan.status}`"
          >
            <p class="sp-plan__title">
              {{ planTitle }}
            </p>
            <p class="sp-plan__meta">
              <span>{{ ownerName(plan.owner, plan.status) }}</span>
              <a
                v-if="plan.advisory"
                class="sp-link"
                :href="advisoryUrl(plan.advisory)"
                target="_blank"
                rel="noopener"
                >{{ plan.advisory }}</a
              >
            </p>
            <p
              v-if="planText"
              class="sp-plan__text"
            >
              {{ planText }}
            </p>
            <p
              v-if="plan.openAdvisory"
              class="sp-plan__text"
            >
              {{ t("SECURITY_POSTURE.FIX_PLAN.TEXT_OPEN", { advisory: plan.openAdvisory }) }}
            </p>
            <div class="sp-plan__actions">
              <VcButton
                v-if="plan.status === 'waiting' || plan.openAdvisory"
                size="sm"
                icon="lucide-life-buoy"
                @click="contact"
                >{{ t("SECURITY_POSTURE.FIX_PLAN.CONTACT") }}</VcButton
              >
              <VcButton
                size="sm"
                variant="outline"
                icon="lucide-copy"
                @click="copyDetails"
                >{{ t("SECURITY_POSTURE.FIX_PLAN.COPY") }}</VcButton
              >
            </div>
          </div>

          <!-- who fixes it and by when; Change opens the same form as Assign -->
          <div
            v-if="f.isOpen"
            class="sp-finding__who"
          >
            <span
              v-if="previewFeatures"
              class="sp-finding__avatar"
              :class="{ 'sp-finding__avatar--none': !f.ownerName }"
              aria-hidden="true"
              >{{ f.ownerName ? f.ownerName[0].toUpperCase() : "?" }}</span
            >
            <span
              v-if="previewFeatures"
              class="sp-finding__who-text"
            >
              <span class="sp-finding__who-label">{{ t("SECURITY_POSTURE.FINDING.OWNER") }}</span>
              <b v-if="f.ownerName">{{ f.ownerName }}<template v-if="isMine"> ({{ t("SECURITY_POSTURE.FINDING.YOU") }})</template></b>
              <b
                v-else
                class="sp-finding__who-none"
                >{{ t("SECURITY_POSTURE.FINDING.NO_OWNER") }}</b
              >
            </span>
            <span class="sp-finding__who-text">
              <span class="sp-finding__who-label">{{ t("SECURITY_POSTURE.FINDING.DUE") }}</span>
              <b :class="{ 'sp-late': f.isPastDue }">{{ dueText }}</b>
            </span>
            <button
              v-if="previewFeatures && canRemediate && f.ownerName && !panel"
              type="button"
              class="sp-link sp-finding__change"
              @click="panel = 'assign'"
            >
              {{ t("SECURITY_POSTURE.FINDING.CHANGE") }}
            </button>
          </div>

          <div
            v-if="f.isOpen && !panel && ((previewFeatures && !f.ownerName) || (details.canAutoFix && canRemediate))"
            class="sp-actions"
          >
            <VcButton
              v-if="details.canAutoFix && canRemediate"
              icon="lucide-wand-sparkles"
              @click="openFix"
              >{{ t("SECURITY_POSTURE.FINDING.REQUEST_FIX") }}</VcButton
            >
            <VcButton
              v-if="previewFeatures && canRemediate && !f.ownerName"
              :variant="details.canAutoFix && canRemediate ? 'secondary' : undefined"
              icon="lucide-user-check"
              :loading="busy"
              @click="assignToMe"
              >{{ t("SECURITY_POSTURE.FINDING.ASSIGN_TO_ME") }}</VcButton
            >
            <VcButton
              v-if="previewFeatures && canRemediate && !f.ownerName"
              variant="outline"
              icon="lucide-users"
              @click="panel = 'assign'"
              >{{ t("SECURITY_POSTURE.FINDING.ASSIGN_ELLIPSIS") }}</VcButton
            >
          </div>
          <p
            v-if="f.isOpen && !panel && (canTakeRisk || canApprove)"
            class="sp-note sp-finding__other"
          >
            {{ t("SECURITY_POSTURE.FINDING.CANT_FIX_NOW") }}
            <button
              v-if="canTakeRisk"
              type="button"
              class="sp-link"
              @click="openRisk"
            >
              {{ t("SECURITY_POSTURE.FINDING.ACCEPT_THE_RISK") }}
            </button>
            <template v-if="canTakeRisk && canApprove"> · </template>
            <button
              v-if="canApprove"
              type="button"
              class="sp-link"
              :disabled="busy"
              @click="markFalsePositive"
            >
              {{ t("SECURITY_POSTURE.FINDING.NOT_REAL") }}
            </button>
          </p>
        </section>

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

        <section
          v-if="whyItMatters || f.frameworks.length || f.externalUrl"
          class="sp-panel"
          data-tour="finding-why"
        >
          <template v-if="whyItMatters">
            <h3 class="sp-section-title">{{ t("SECURITY_POSTURE.FINDING.WHY_IT_MATTERS") }}</h3>
            <p
              v-if="plan?.details"
              class="sp-text"
            >
              {{ plan.details }}
            </p>
            <p class="sp-text">{{ whyItMatters }}</p>
          </template>
          <div
            v-if="f.frameworks.length"
            class="sp-actions"
          >
            <span
              v-for="fw in f.frameworks"
              :key="fw.framework + fw.ref"
              class="sp-tag"
              >{{ frameworkLabel(fw.framework) }} · {{ fw.ref }}</span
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
          v-if="details.advisories.length || virtoAdvisory"
          class="sp-panel"
        >
          <h3 class="sp-section-title">{{ t("SECURITY_POSTURE.FINDING.ADVISORIES") }}</h3>
          <!-- the Virto advisory that names the fix, when the finding is on a library it covers -->
          <div
            v-if="virtoAdvisory"
            class="sp-advisory"
          >
            <b>{{ virtoAdvisory.id }}</b> · {{ virtoAdvisory.summary }}
            <a
              class="sp-link"
              :href="advisoryUrl(virtoAdvisory.id)"
              target="_blank"
              rel="noopener"
              >{{ t("SECURITY_POSTURE.FINDING.DETAILS") }}</a
            >
          </div>
          <p
            v-if="virtoAdvisory && details.advisories.length"
            class="sp-note"
          >
            {{ t("SECURITY_POSTURE.FINDING.LIBRARY_ADVISORIES") }}
          </p>
          <div
            v-for="a in details.advisories"
            :key="a.id"
            class="sp-advisory"
          >
            <b>{{ a.id }}</b> · {{ a.summary }}
            <span class="sp-note">{{ advisoryFixedIn(a) }}{{ a.exploited ? ` · ${t("SECURITY_POSTURE.FINDING.EXPLOITED_LOWER")}` : "" }}</span>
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
          <dl class="sp-kv sp-evidence">
            <template
              v-for="row in evidence"
              :key="row.key"
            >
              <dt>{{ row.label }}</dt>
              <dd :class="{ 'sp-evidence--bad': row.ok === false, 'sp-evidence--ok': row.ok === true }">
                <b>{{ row.value }}</b>
                <span
                  v-if="row.expected"
                  class="sp-evidence__expected"
                  >{{ t("SECURITY_POSTURE.FINDING.EXPECTED", { value: row.expected }) }}</span
                >
              </dd>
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
import { notification, useBlade, useBladeWidgets, usePermissions, useUser, type IBladeToolbar } from "@vc-shell/framework";
import { VcBanner, VcBlade, VcButton, VcCard, VcContainer, VcInput, VcSelect, VcStatus, VcTextarea } from "@vc-shell/framework/ui";
import { computed, ref, watch } from "vue";
import { api, type ChangeRequest, type FindingDetails } from "../api";
import {
  changeVariant,
  daysUntil,
  evidenceLabel,
  evidenceValue,
  formatDate,
  formatDateTime,
  severityVariant,
  STATE_LABELS,
  stateVariant,
} from "../format";
import { expectationsFromCel, expectedText, frameworkLabel, meets } from "../evidence-check";
import { advisoryUrl, componentName, contactVirto, copySupportDetails, fixPlanOf, isVirtoAdvisory, ownerName } from "../fix-plan";
import { t } from "../i18n";
import { loadPreviewFeatures, previewFeatures } from "../preview";
import { useRefreshOnReturn } from "../refresh-on-return";

// ---- a vulnerable package: who updates which component, to which release ----
const plan = computed(() => (details.value ? fixPlanOf(details.value.finding) : undefined));
const planTitle = computed(() => {
  const p = plan.value;
  if (!p) return "";
  const from = `${componentName(p.component)} ${p.componentVersion ?? ""}`.trim();
  return p.version
    ? t("SECURITY_POSTURE.FIX_PLAN.TITLE_UPDATE", { component: from, version: p.version })
    : t("SECURITY_POSTURE.FIX_PLAN.TITLE_NO_FIX", { component: from });
});
const planText = computed(() => {
  const p = plan.value;
  if (!p) return "";
  const name = componentName(p.component);
  switch (p.status) {
    case "available":
      return "";
    case "hosting":
      return p.version ? t("SECURITY_POSTURE.FIX_PLAN.TEXT_HOSTING", { version: p.version }) : t("SECURITY_POSTURE.FIX_PLAN.TEXT_HOSTING_LATER");
    case "author":
      return t("SECURITY_POSTURE.FIX_PLAN.TEXT_AUTHOR", { component: name });
    default:
      return t("SECURITY_POSTURE.FIX_PLAN.TEXT_WAITING", { component: name });
  }
});
// the Virto advisory of a library finding isn't among the finding's own advisories: show it first, from the plan
const virtoAdvisory = computed(() => {
  const p = plan.value;
  if (!p?.advisory || !isVirtoAdvisory(p.advisory) || details.value?.advisories.some((a) => a.id === p.advisory)) return undefined;
  return { id: p.advisory, summary: p.summary ?? "" };
});
// a library's fixed version isn't something the customer installs: they get it with the platform or module release
function advisoryFixedIn(a: { id: string; fixed?: string | null }) {
  const p = plan.value;
  if (!a.fixed) return t("SECURITY_POSTURE.FINDING.FIXED_IN", { version: t("SECURITY_POSTURE.FINDING.NO_FIXED_VERSION") });
  if (!p || p.component === "runtime" || isVirtoAdvisory(a.id)) return t("SECURITY_POSTURE.FINDING.FIXED_IN", { version: a.fixed });
  const component = componentName(p.component);
  return p.version
    ? t("SECURITY_POSTURE.FIX_PLAN.LIBRARY_FIXED_IN", { fixed: a.fixed, component, version: p.version })
    : t("SECURITY_POSTURE.FIX_PLAN.LIBRARY_FIXED_LATER", { fixed: a.fixed, component });
}
async function copyDetails() {
  if (details.value && (await copySupportDetails(details.value.finding))) notification.success(t("SECURITY_POSTURE.FIX_PLAN.COPIED"));
}
async function contact() {
  if (details.value && (await contactVirto(details.value.finding))) notification.success(t("SECURITY_POSTURE.FIX_PLAN.COPIED_CONTACT"));
}

defineBlade({ url: "/security-finding", name: "SecurityPostureFinding", permissions: ["security-posture:read"] });

const { param, callParent, openBlade } = useBlade();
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
const canAssess = computed(() => hasAccess("security-posture:assess"));
const canTakeRisk = computed(() => canAcceptRisk.value && details.value?.finding.state !== "FixProposed");
const checking = ref(false);

/** runs the checks again; a fixed finding closes by itself */
async function checkAgain() {
  checking.value = true;
  try {
    await api.runAssessment();
    await load();
    callParent("reload");
    notification.success(details.value?.finding.isOpen ? t("SECURITY_POSTURE.FINDING.STILL_OPEN") : t("SECURITY_POSTURE.FINDING.NOW_RESOLVED"));
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    checking.value = false;
  }
}

async function markFalsePositive() {
  busy.value = true;
  try {
    await api.falsePositive(f.value.id);
    await afterChange(t("SECURITY_POSTURE.FINDING.MARKED_FALSE_POSITIVE"));
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    busy.value = false;
  }
}
const isMine = computed(() => !!f.value.ownerName && f.value.ownerName === user.value?.userName);

const dueText = computed(() => {
  const days = daysUntil(f.value.dueDate);
  if (days === undefined) return t("SECURITY_POSTURE.FINDING.NO_DUE_DATE");
  const date = formatDate(f.value.dueDate);
  if (days < 0) return `${date} · ${t("SECURITY_POSTURE.FINDING.DAYS_LATE", { days: -days })}`;
  if (days === 0) return `${date} · ${t("SECURITY_POSTURE.FINDING.TODAY")}`;
  return `${date} · ${t("SECURITY_POSTURE.FINDING.IN_DAYS", { days })}`;
});

const SEVERITY_KEYS: Record<string, string> = {
  Critical: "SECURITY_POSTURE.FINDING_LIST.SEVERITY_CRITICAL",
  High: "SECURITY_POSTURE.FINDING_LIST.SEVERITY_HIGH",
  Medium: "SECURITY_POSTURE.FINDING_LIST.SEVERITY_MEDIUM",
  Low: "SECURITY_POSTURE.FINDING_LIST.SEVERITY_LOW",
};
const severityLabel = (severity: string) => (SEVERITY_KEYS[severity] ? t(SEVERITY_KEYS[severity]) : severity);

/** the asset's own id and name are in the header already */
const HIDDEN_EVIDENCE = new Set(["item.id", "item.name"]);
/** a vulnerable package's plan already says what to update, who does it and to which release */
const PLAN_EVIDENCE = new Set(["component", "componentVersion", "owner", "fixedIn"]);
const FOUND_IN_KEYS: Record<string, string> = {
  loaded: "SECURITY_POSTURE.FIX_PLAN.FOUND_LOADED",
  deps: "SECURITY_POSTURE.FIX_PLAN.FOUND_SHIPPED",
  file: "SECURITY_POSTURE.FIX_PLAN.FOUND_SHIPPED",
  shipped: "SECURITY_POSTURE.FIX_PLAN.FOUND_OLD_COPY",
};
function evidenceText(key: string, value: unknown) {
  if (key === "foundIn" && typeof value === "string" && FOUND_IN_KEYS[value]) return t(FOUND_IN_KEYS[value]);
  if (key === "module" && typeof value === "string") return componentName(value);
  return evidenceValue(value);
}
/** what the check saw, with what the control expects next to it; what fails comes first */
const evidence = computed(() => {
  const expectations = expectationsFromCel(details.value?.control?.check.cel);
  return Object.entries(details.value?.finding.evidence ?? {})
    .filter(([k]) => !k.startsWith("advisory.") && !HIDDEN_EVIDENCE.has(k) && !(plan.value && (k.startsWith("fix.") || PLAN_EVIDENCE.has(k))))
    .map(([key, value]) => {
      const e = expectations.get(key);
      return { key, label: evidenceLabel(key), value: evidenceText(key, value), expected: e ? expectedText(e) : undefined, ok: e ? meets(value, e) : undefined };
    })
    .sort((a, b) => Number(a.ok !== false) - Number(b.ok !== false));
});

const fixLabel = computed(
  () =>
    ({ automatic: t("SECURITY_POSTURE.FINDING.FIX_AUTOMATIC"), guided: t("SECURITY_POSTURE.FINDING.FIX_GUIDED"), hosting: t("SECURITY_POSTURE.FINDING.FIX_HOSTING") })[details.value?.control?.remediation.kind ?? "guided"] ??
    t("SECURITY_POSTURE.FINDING.FIX_GUIDED"),
);
/** Imported findings and feeds bring their own links: only http(s) ones become links, never javascript: or data:. */
function safeUrl(url?: string): string | undefined {
  return url && /^https?:\/\//i.test(url.trim()) ? url.trim() : undefined;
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
  {
    id: "scan",
    title: checking.value ? t("SECURITY_POSTURE.OVERVIEW.ASSESSING") : t("SECURITY_POSTURE.OVERVIEW.ASSESS_NOW"),
    icon: "lucide-play",
    isVisible: canAssess.value,
    disabled: checking.value,
    clickHandler: checkAgain,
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
]);

void loadPreviewFeatures();
watch(param, load, { immediate: true });

useRefreshOnReturn(load);

// History: a widget with the number of events; it opens them as a grid
const historyCount = computed(() => details.value?.events.length ?? 0);
useBladeWidgets([
  {
    id: "SecurityPostureFindingHistoryWidget",
    icon: "lucide-history",
    title: "SECURITY_POSTURE.FINDING.HISTORY",
    badge: historyCount,
    loading,
    onClick: () => details.value && openBlade({ name: "SecurityPostureFindingHistory", param: details.value.finding.id }),
    onRefresh: load,
  },
]);
</script>

<style lang="scss">

@use "../styles/shared";

/* the fix plan of a vulnerable package: one line to act on, then who and which advisory */
.sp-plan {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin: 4px 0 12px;
  padding: 12px 14px;
  border: 1px solid var(--surface-border, #e5e7eb);
  border-inline-start: 3px solid var(--success-500, #22c55e);
  border-radius: 8px;
  background: var(--additional-50, #fff);

  &.is-waiting,
  &.is-author {
    border-inline-start-color: var(--warning-500, #f59e0b);
  }

  &.is-hosting {
    border-inline-start-color: var(--info-500, #3b82f6);
  }

  p {
    margin: 0;
  }

  &__title {
    font-size: 15px;
    font-weight: 600;
    line-height: 1.4;
    color: var(--neutrals-900, #111827);
  }

  &__meta {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    gap: 4px 12px;
    font-size: 13px;
    line-height: 1.5;
    color: var(--neutrals-600, #4b5563);

    // the shared link padding would push the advisory below the owner text; [dir] outranks the shared [dir] .sp-link
    [dir] & .sp-link {
      padding: 0;
      min-height: 0;
    }
  }

  &__text {
    font-size: 13px;
    line-height: 1.5;
    color: var(--neutrals-700, #374151);
  }

  &__actions {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-top: 6px;
  }
}

[data-theme="dark"] .sp-plan {
  &__title {
    color: var(--neutrals-50, #f9fafb);
  }

  &__text {
    color: var(--neutrals-300, #d1d5db);
  }
}

.sp-finding {
  &__meta {
    flex-basis: 100%;
  }

  &__fix {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 14px 16px;
    border: 1px solid var(--border-default, #ebebeb);
    border-radius: 12px;

    &--open {
      border-color: var(--primary-200, #bfd5f5);
      background: var(--primary-50, #f2f7fd);
    }

    > * {
      margin: 0;
    }

    .sp-actions {
      margin-top: 4px;
    }

    // setting names like IdentityOptions__Lockout__DefaultLockoutTimeSpan would run off a phone screen
    .sp-text {
      overflow-wrap: anywhere;
    }
  }

  &__who {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px 20px;
    padding: 10px 12px;
    border-radius: 8px;
    background: var(--bg-surface, #fff);
    border: 1px solid var(--primary-100, #dbe8fa);
  }

  &__avatar {
    flex: none;
    width: 28px;
    height: 28px;
    margin-inline-end: -12px;
    border-radius: 50%;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    font-size: 13px;
    font-weight: 600;
    color: var(--primary-700, #1d4f99);
    background: var(--primary-100, #dbe8fa);

    &--none {
      color: var(--neutrals-500, #6b7280);
      background: var(--neutrals-100, #f3f4f6);
    }
  }

  &__who-text {
    display: inline-flex;
    flex-direction: column;
    line-height: 1.3;

    b {
      font-size: 14px;
      font-weight: 600;
    }
  }

  &__who-label {
    font-size: 12px;
    text-transform: uppercase;
    letter-spacing: 0.03em;
    color: var(--neutrals-500, #6b7280);
  }

  &__who-none {
    color: var(--neutrals-500, #6b7280);
  }

  [dir] &__change,
  &__change {
    margin-inline-start: auto;
    padding: 0;
    border: 0;
    background: none;
    font: inherit;
    font-size: 13px;
    cursor: pointer;
  }

  &__fix-kind {
    font-weight: 400;
    text-transform: none;
    letter-spacing: 0;
    color: var(--neutrals-500, #6b7280);
  }

  // "Can't fix it now?" sits apart from the buttons, under a hairline
  &__other {
    padding-top: 10px;
    border-top: 1px solid var(--primary-100, #dbe8fa);

    [dir] & .sp-link,
    .sp-link {
      padding: 0;
      border: 0;
      background: none;
      font: inherit;
      cursor: pointer;
    }
  }

}

.sp-evidence {
  dd {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    gap: 2px 8px;
  }

  b {
    font-weight: 600;
  }

  &--bad b {
    color: var(--color-danger-600, #ed2020);
  }

  &--ok b {
    color: var(--color-success-600, #357a50);
  }

  &__expected {
    font-size: 12px;
    color: var(--neutrals-500, #6b7280);
  }
}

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
