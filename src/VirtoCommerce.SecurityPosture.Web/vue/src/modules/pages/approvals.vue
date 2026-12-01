<template>
  <VcBlade
    title="Approvals"
    :subtitle="pendingCount ? `${pendingCount} waiting for a decision` : 'Nothing waiting'"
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
          You can see requests but not decide them: approving needs the security-posture:approve permission.
        </VcBanner>

        <p
          v-if="!pendingCount && !loading"
          class="sp-empty"
        >
          No fix or risk acceptance waits for approval.
        </p>

        <article
          v-for="c in pendingChanges"
          :key="c.id"
          class="sp-card sp-approval" data-tour="approval"
        >
          <header class="sp-approval__header">
            <div>
              <h4>{{ c.title }}</h4>
              <p>{{ c.number }} · fix · requested by {{ c.requestedBy }} via {{ c.requestedVia }} · {{ relative(c.createdDate) }}</p>
            </div>
            <span class="sp-approval__points">+{{ c.scoreGain }} pts</span>
          </header>
          <div class="sp-diff">
            <span class="sp-diff__from">{{ c.beforeValue }}</span>
            <span aria-hidden="true">→</span>
            <span class="sp-diff__to">{{ c.afterValue }}</span>
          </div>
          <dl class="sp-kv">
            <dt>Changes</dt>
            <dd>{{ c.targetName }}<template v-if="c.targetObjectType"> ({{ c.targetObjectType }} {{ c.targetObjectId }})</template></dd>
            <dt>Affects</dt>
            <dd>{{ c.blastRadius }}</dd>
            <template v-if="c.risk">
              <dt>Risk</dt>
              <dd>{{ c.risk }}</dd>
            </template>
            <template v-if="c.reason">
              <dt>Note</dt>
              <dd>{{ c.reason }}</dd>
            </template>
          </dl>
          <p
            v-if="isMine(c.requestedBy)"
            class="sp-note"
          >
            You requested this; another person must approve it.
          </p>
          <div
            v-else-if="canApprove"
            class="sp-actions"
          >
            <VcButton
              icon="lucide-check"
              :loading="busyId === c.id"
              @click="approveChange(c.id)"
              >Approve and apply</VcButton
            >
            <VcButton
              variant="outline"
              icon="lucide-x"
              @click="rejectChange(c.id)"
              >Reject</VcButton
            >
            <VcButton
              variant="ghost"
              @click="openFinding(c.findingId)"
              >Open finding</VcButton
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
              <h4>Accept risk: {{ r.findingTitle }}</h4>
              <p>{{ r.controlId }} · requested by {{ r.requestedBy }} · {{ relative(r.createdDate) }}</p>
            </div>
            <VcStatus :variant="severityVariant(r.severity)">{{ r.severity }}</VcStatus>
          </header>
          <dl class="sp-kv">
            <dt>Until</dt>
            <dd>{{ formatDate(r.expiresDate) }} ({{ daysUntil(r.expiresDate) }} days)</dd>
            <dt>Reason</dt>
            <dd>{{ r.reason }}</dd>
            <template v-if="r.compensatingControl">
              <dt>Meanwhile</dt>
              <dd>{{ r.compensatingControl }}</dd>
            </template>
          </dl>
          <p
            v-if="isMine(r.requestedBy)"
            class="sp-note"
          >
            You requested this; another person must approve it.
          </p>
          <div
            v-else-if="canApprove"
            class="sp-actions"
          >
            <VcButton
              icon="lucide-check"
              :loading="busyId === r.id"
              @click="approveRisk(r.id)"
              >Accept the risk</VcButton
            >
            <VcButton
              variant="outline"
              icon="lucide-x"
              @click="rejectRisk(r.id)"
              >Reject</VcButton
            >
          </div>
        </article>

        <section
          v-if="recent.length"
          class="sp-panel" data-tour="approvals-recent"
        >
          <h3 class="sp-section-title">Recent decisions</h3>
          <div class="sp-scroll">
            <table class="sp-table sp-table--stack">
              <thead>
                <tr>
                  <th>Request</th>
                  <th>Change</th>
                  <th>State</th>
                  <th>Decided by</th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="d in recent"
                  :key="d.id"
                >
                  <td data-label="Request">{{ d.label }}</td>
                  <td data-label="Change">{{ d.what }}</td>
                  <td data-label="State">
                    <VcStatus :variant="d.variant">{{ d.state }}</VcStatus>
                  </td>
                  <td data-label="Decided by">{{ d.by ?? "—" }}</td>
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
  Approved: { label: "Accepted", variant: "success" },
  Rejected: { label: "Rejected", variant: "danger" },
  Expired: { label: "Expired", variant: "warning" },
  Revoked: { label: "Revoked", variant: "info" },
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
        id: r.id, at: r.decidedDate ?? r.createdDate, label: "Risk", what: `${r.controlId} ${r.findingTitle}, until ${formatDate(r.expiresDate)}`,
        state: RISK_STATES[r.state]?.label ?? r.state, variant: RISK_STATES[r.state]?.variant ?? "info", by: r.approvedBy,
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
    notification.error(`Couldn't load approvals: ${(error as Error).message}`);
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

const approveChange = (id: string) =>
  decide(id, () => api.approveChange(id), (state) => (state === "Verified" ? "Applied and verified: the finding is resolved." : state === "Failed" ? "The change failed; see the request." : "Applied."));
const rejectChange = (id: string) => decide(id, () => api.rejectChange(id), () => "Rejected.");
const approveRisk = (id: string) => decide(id, () => api.approveRisk(id), () => "Risk accepted until the end date.");
const rejectRisk = (id: string) => decide(id, () => api.rejectRisk(id), () => "Rejected.");

function openFinding(id: string) {
  openBlade({ name: "SecurityPostureFinding", param: id });
}

const toolbar: IBladeToolbar[] = [{ id: "refresh", title: "Refresh", icon: "lucide-refresh-cw", clickHandler: load }];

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
