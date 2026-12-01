<template>
  <VcBlade
    :title="t('SECURITY_POSTURE.APPROVALS.TITLE')"
    :subtitle="pendingCount ? t('SECURITY_POSTURE.APPROVALS.WAITING', { count: pendingCount }) : t('SECURITY_POSTURE.APPROVALS.NOTHING_WAITING')"
    :toolbar-items="toolbar"
    :loading="loading"
    width="60%"
  >
    <VcContainer>
      <div class="sp-page" data-tour="approvals-page">
        <VcBanner
          v-if="!canApprove"
          variant="info"
          icon="lucide-info"
        >
          {{ t("SECURITY_POSTURE.APPROVALS.NO_APPROVE_PERMISSION") }}
        </VcBanner>

        <p
          v-if="!pendingCount && !loading"
          class="sp-empty"
        >
          {{ t("SECURITY_POSTURE.APPROVALS.EMPTY") }}
        </p>

        <article
          v-for="c in pendingChanges"
          :key="c.id"
          class="sp-card sp-approval" data-tour="approval"
        >
          <header class="sp-approval__header">
            <div>
              <h4>{{ c.title }}</h4>
              <p>{{ t("SECURITY_POSTURE.APPROVALS.FIX_REQUESTED", { number: c.number, user: c.requestedBy, via: c.requestedVia, when: relative(c.createdDate) }) }}</p>
            </div>
            <span class="sp-approval__points">{{ t("SECURITY_POSTURE.APPROVALS.POINTS", { points: c.scoreGain }) }}</span>
          </header>
          <div class="sp-diff">
            <span class="sp-diff__from">{{ c.beforeValue }}</span>
            <span aria-hidden="true">→</span>
            <span class="sp-diff__to">{{ c.afterValue }}</span>
          </div>
          <dl class="sp-kv">
            <dt>{{ t("SECURITY_POSTURE.APPROVALS.CHANGES") }}</dt>
            <dd>{{ c.targetName }}<template v-if="c.targetObjectType"> ({{ c.targetObjectType }} {{ c.targetObjectId }})</template></dd>
            <dt>{{ t("SECURITY_POSTURE.APPROVALS.AFFECTS") }}</dt>
            <dd>{{ c.blastRadius }}</dd>
            <template v-if="c.risk">
              <dt>{{ t("SECURITY_POSTURE.APPROVALS.RISK") }}</dt>
              <dd>{{ c.risk }}</dd>
            </template>
            <template v-if="c.reason">
              <dt>{{ t("SECURITY_POSTURE.APPROVALS.NOTE") }}</dt>
              <dd>{{ c.reason }}</dd>
            </template>
          </dl>
          <p
            v-if="isMine(c.requestedBy)"
            class="sp-note"
          >
            {{ t("SECURITY_POSTURE.APPROVALS.SELF_REQUESTED") }}
          </p>
          <div
            v-else-if="canApprove"
            class="sp-actions"
          >
            <VcButton
              icon="lucide-check"
              :loading="busyId === c.id"
              @click="approveChange(c.id)"
              >{{ t("SECURITY_POSTURE.APPROVALS.APPROVE_AND_APPLY") }}</VcButton
            >
            <VcButton
              variant="outline"
              icon="lucide-x"
              @click="rejectChange(c.id)"
              >{{ t("SECURITY_POSTURE.APPROVALS.REJECT") }}</VcButton
            >
            <VcButton
              variant="ghost"
              @click="openFinding(c.findingId)"
              >{{ t("SECURITY_POSTURE.APPROVALS.OPEN_FINDING") }}</VcButton
            >
          </div>
        </article>

        <article
          v-for="r in pendingRisks"
          :key="r.id"
          class="sp-card sp-approval"
        >
          <header class="sp-approval__header">
            <div>
              <h4>{{ t("SECURITY_POSTURE.APPROVALS.ACCEPT_RISK_TITLE", { title: r.findingTitle }) }}</h4>
              <p>{{ t("SECURITY_POSTURE.APPROVALS.RISK_REQUESTED", { control: r.controlId, user: r.requestedBy, when: relative(r.createdDate) }) }}</p>
            </div>
            <VcStatus :variant="severityVariant(r.severity)">{{ r.severity }}</VcStatus>
          </header>
          <dl class="sp-kv">
            <dt>{{ t("SECURITY_POSTURE.APPROVALS.UNTIL") }}</dt>
            <dd>{{ t("SECURITY_POSTURE.APPROVALS.UNTIL_DAYS", { date: formatDate(r.expiresDate), days: daysUntil(r.expiresDate) }) }}</dd>
            <dt>{{ t("SECURITY_POSTURE.APPROVALS.REASON") }}</dt>
            <dd>{{ r.reason }}</dd>
            <template v-if="r.compensatingControl">
              <dt>{{ t("SECURITY_POSTURE.APPROVALS.MEANWHILE") }}</dt>
              <dd>{{ r.compensatingControl }}</dd>
            </template>
          </dl>
          <p
            v-if="isMine(r.requestedBy)"
            class="sp-note"
          >
            {{ t("SECURITY_POSTURE.APPROVALS.SELF_REQUESTED") }}
          </p>
          <div
            v-else-if="canApprove"
            class="sp-actions"
          >
            <VcButton
              icon="lucide-check"
              :loading="busyId === r.id"
              @click="approveRisk(r.id)"
              >{{ t("SECURITY_POSTURE.APPROVALS.ACCEPT_THE_RISK") }}</VcButton
            >
            <VcButton
              variant="outline"
              icon="lucide-x"
              @click="rejectRisk(r.id)"
              >{{ t("SECURITY_POSTURE.APPROVALS.REJECT") }}</VcButton
            >
          </div>
        </article>

        <section
          v-if="recent.length"
          class="sp-panel" data-tour="approvals-recent"
        >
          <h3 class="sp-section-title">{{ t("SECURITY_POSTURE.APPROVALS.RECENT_DECISIONS") }}</h3>
          <div class="sp-scroll">
            <table class="sp-table sp-table--stack">
              <thead>
                <tr>
                  <th>{{ t("SECURITY_POSTURE.APPROVALS.COL_REQUEST") }}</th>
                  <th>{{ t("SECURITY_POSTURE.APPROVALS.COL_CHANGE") }}</th>
                  <th>{{ t("SECURITY_POSTURE.APPROVALS.COL_STATE") }}</th>
                  <th>{{ t("SECURITY_POSTURE.APPROVALS.COL_DECIDED_BY") }}</th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="d in recent"
                  :key="d.id"
                >
                  <td :data-label="t('SECURITY_POSTURE.APPROVALS.COL_REQUEST')">{{ d.label }}</td>
                  <td :data-label="t('SECURITY_POSTURE.APPROVALS.COL_CHANGE')">{{ d.what }}</td>
                  <td :data-label="t('SECURITY_POSTURE.APPROVALS.COL_STATE')">
                    <VcStatus :variant="d.variant">{{ d.state }}</VcStatus>
                  </td>
                  <td :data-label="t('SECURITY_POSTURE.APPROVALS.COL_DECIDED_BY')">{{ d.by ?? "—" }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </VcContainer>
  </VcBlade>
</template>

<script setup lang="ts">
import { notification, useBlade, usePermissions, useUser, type IBladeToolbar } from "@vc-shell/framework";
import { VcBanner, VcBlade, VcButton, VcContainer, VcStatus } from "@vc-shell/framework/ui";
import { computed, onMounted, ref } from "vue";
import { api, type ChangeRequest, type RiskAcceptance } from "../api";
import { changeVariant, daysUntil, formatDate, relative, severityVariant, STATE_LABELS } from "../format";
import { t } from "../i18n";

defineBlade({ url: "/security-approvals", name: "SecurityPostureApprovals", isWorkspace: true, permissions: ["security-posture:read"] });

const { openBlade } = useBlade();
const { hasAccess } = usePermissions();
const { user } = useUser();

const changes = ref<ChangeRequest[]>([]);
const risks = ref<RiskAcceptance[]>([]);
const loading = ref(false);
const busyId = ref<string>();

const canApprove = computed(() => hasAccess("security-posture:approve"));
const pendingChanges = computed(() => changes.value.filter((c) => c.state === "PendingApproval"));
const pendingRisks = computed(() => risks.value.filter((r) => r.state === "Pending"));
const pendingCount = computed(() => pendingChanges.value.length + pendingRisks.value.length);
// Both kinds of decision, newest first: fixes and accepted risks are what an approver signs off.
const RISK_STATES: Record<string, { label: string; variant: "success" | "danger" | "info" | "warning" }> = {
  Approved: { label: "SECURITY_POSTURE.APPROVALS.RISK_STATE_ACCEPTED", variant: "success" },
  Rejected: { label: "SECURITY_POSTURE.APPROVALS.RISK_STATE_REJECTED", variant: "danger" },
  Expired: { label: "SECURITY_POSTURE.APPROVALS.RISK_STATE_EXPIRED", variant: "warning" },
  Revoked: { label: "SECURITY_POSTURE.APPROVALS.RISK_STATE_REVOKED", variant: "info" },
};
const recent = computed(() =>
  [
    ...changes.value
      .filter((c) => c.state !== "PendingApproval")
      .map((c) => ({
        id: c.id, at: c.decidedDate ?? c.createdDate, label: c.number, what: `${c.targetName}: ${c.beforeValue} → ${c.afterValue}`,
        state: STATE_LABELS[c.state] ?? c.state, variant: changeVariant(c.state), by: c.approvedBy,
      })),
    ...risks.value
      .filter((r) => r.state !== "Pending")
      .map((r) => ({
        id: r.id, at: r.decidedDate ?? r.createdDate, label: t("SECURITY_POSTURE.APPROVALS.RISK"),
        what: t("SECURITY_POSTURE.APPROVALS.RISK_UNTIL", { control: r.controlId, title: r.findingTitle, date: formatDate(r.expiresDate) }),
        state: RISK_STATES[r.state] ? t(RISK_STATES[r.state].label) : r.state, variant: RISK_STATES[r.state]?.variant ?? "info", by: r.approvedBy,
      })),
  ]
    .sort((a, b) => (b.at ?? "").localeCompare(a.at ?? ""))
    .slice(0, 15),
);

const isMine = (name: string) => !!name && name === user.value?.userName;

async function load() {
  loading.value = true;
  try {
    const [c, r] = await Promise.all([api.changes(), api.risks()]);
    changes.value = c.results;
    risks.value = r.results;
  } catch (error) {
    notification.error(t("SECURITY_POSTURE.APPROVALS.LOAD_FAILED", { error: (error as Error).message }));
  } finally {
    loading.value = false;
  }
}

async function decide(id: string, action: () => Promise<{ state: string }>, done: (state: string) => string) {
  busyId.value = id;
  try {
    const result = await action();
    notification.success(done(result.state));
    await load();
  } catch (error) {
    notification.error((error as Error).message);
  } finally {
    busyId.value = undefined;
  }
}

function approvedMessage(state: string): string {
  if (state === "Verified") return t("SECURITY_POSTURE.APPROVALS.APPLIED_VERIFIED");
  if (state === "Failed") return t("SECURITY_POSTURE.APPROVALS.CHANGE_FAILED");
  return t("SECURITY_POSTURE.APPROVALS.APPLIED");
}
const approveChange = (id: string) => decide(id, () => api.approveChange(id), approvedMessage);
const rejectChange = (id: string) => decide(id, () => api.rejectChange(id), () => t("SECURITY_POSTURE.APPROVALS.REJECTED"));
const approveRisk = (id: string) => decide(id, () => api.approveRisk(id), () => t("SECURITY_POSTURE.APPROVALS.RISK_ACCEPTED"));
const rejectRisk = (id: string) => decide(id, () => api.rejectRisk(id), () => t("SECURITY_POSTURE.APPROVALS.REJECTED"));

function openFinding(id: string) {
  openBlade({ name: "SecurityPostureFinding", param: id });
}

const toolbar = computed<IBladeToolbar[]>(() => [
  { id: "refresh", title: t("SECURITY_POSTURE.APPROVALS.REFRESH"), icon: "lucide-refresh-cw", clickHandler: load },
]);

onMounted(load);
</script>

<style lang="scss">
@use "../styles/shared";

.sp-approval {
  &__header {
    display: flex;
    justify-content: space-between;
    gap: 12px;
    align-items: flex-start;
  }

  &__points {
    font-weight: 700;
    color: var(--color-success-600, #357a50);
    white-space: nowrap;
  }
}
</style>
