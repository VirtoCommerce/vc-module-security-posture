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
          v-if="canApprove"
          class="sp-approvals-intro"
        >
          {{ t("SECURITY_POSTURE.APPROVALS.INTRO") }}
        </p>

        <EmptyState
          v-if="!pendingCount && !loading"
          icon="lucide-check-check"
          :title="t('SECURITY_POSTURE.APPROVALS.EMPTY_ALL')"
          :text="t('SECURITY_POSTURE.APPROVALS.EMPTY_ALL_TEXT')"
        />

        <!-- Security Guard: requests waiting for a second person, and access running now -->
        <section
          v-if="guardLoaded"
          class="sp-panel sp-guard-requests"
          data-tour="guard-requests"
        >
          <header class="sp-panel__header">
            <h3>{{ t("SECURITY_POSTURE.APPROVALS.GUARD_TITLE") }}</h3>
            <button
              type="button"
              class="sp-link"
              @click="openGuard"
            >
              {{ t("SECURITY_POSTURE.APPROVALS.GUARD_OPEN") }}
            </button>
          </header>
          <!-- with nothing waiting at all, the page says so once, above -->
          <EmptyState
            v-if="!pendingGuard.length && !runningAccess.length && pendingCount"
            icon="lucide-shield-check"
            :title="t('SECURITY_POSTURE.APPROVALS.GUARD_EMPTY')"
            :text="t('SECURITY_POSTURE.APPROVALS.GUARD_EMPTY_TEXT')"
          />

          <template
            v-for="group in guardGroups"
            :key="group.key"
          >
            <h4
              v-if="guardGroups.length > 1 || group.key === 'mine'"
              class="sp-section-title"
            >
              {{ group.title }}
            </h4>
            <article
              v-for="g in group.items"
              :key="g.id"
              class="sp-card sp-approval sp-gr"
              :class="`sp-gr--${guardRisk(g).tone}`"
              data-tour="guard-request"
            >
              <header class="sp-approval__header">
                <div>
                  <h4>{{ guardSummary(g) }}</h4>
                  <p>{{ t("SECURITY_POSTURE.APPROVALS.GUARD_REQUESTED", { number: g.number, user: g.requestedBy, when: relative(g.createdDate) }) }}</p>
                </div>
                <VcStatus :variant="guardRisk(g).tone">{{ guardRisk(g).label }}</VcStatus>
              </header>

              <!-- what the operation changes, from the request's before and after -->
              <ul
                v-if="guardDiff(g).length"
                class="sp-gr__diff"
              >
                <li
                  v-for="d in guardDiff(g)"
                  :key="d.key"
                >
                  <span class="sp-gr__field">{{ d.label }}</span>
                  <span>
                    <template v-if="d.from !== undefined">
                      <span class="sp-diff__from">{{ d.from }}</span>
                      <span
                        class="sp-gr__arrow"
                        aria-hidden="true"
                        >→</span
                      >
                    </template>
                    <span class="sp-diff__to">{{ d.to }}</span>
                  </span>
                </li>
              </ul>

              <p
                v-if="g.comment"
                class="sp-gr__reason"
              >
                <span class="sp-gr__field">{{ t("SECURITY_POSTURE.APPROVALS.REASON") }}</span>
                {{ g.comment }}
              </p>

              <footer class="sp-gr__footer">
              <p class="sp-note">
                <template v-if="g.ruleTitle || g.ruleId">{{ g.ruleTitle ?? g.ruleId }}<template v-if="g.ruleTitle && g.ruleId"> ({{ g.ruleId }})</template> · </template>
                <template v-if="g.client">{{ g.client }} · </template>
                {{ requestExpires(g) }}
              </p>

              <div
                v-if="sameUser(g.requestedBy, user?.userName)"
                class="sp-gr__mine"
              >
                <p class="sp-note">{{ t("SECURITY_POSTURE.APPROVALS.GUARD_SELF") }}</p>
                <VcButton
                  variant="outline"
                  size="sm"
                  icon="lucide-undo-2"
                  :loading="busyId === g.id"
                  :disabled="!!busyId"
                  @click="withdrawGuard(g)"
                  >{{ t("SECURITY_POSTURE.APPROVALS.WITHDRAW") }}</VcButton
                >
              </div>
              <div
                v-else-if="canApprove"
                class="sp-actions"
              >
                <VcButton
                  variant="secondary"
                  icon="lucide-check"
                  :loading="busyId === g.id"
                  @click="approveGuard(g)"
                  >{{ t("SECURITY_POSTURE.APPROVALS.GUARD_APPROVE") }}</VcButton
                >
                <VcButton
                  variant="outline"
                  icon="lucide-x"
                  @click="rejectGuard(g.id)"
                  >{{ t("SECURITY_POSTURE.APPROVALS.REJECT") }}</VcButton
                >
              </div>
              </footer>
            </article>
          </template>

          <template v-if="runningAccess.length">
            <h4 class="sp-section-title">{{ t("SECURITY_POSTURE.APPROVALS.GUARD_ACCESS_RUNNING") }}</h4>
            <ul class="sp-guard-running">
              <li
                v-for="p in runningAccess"
                :key="p.id"
              >
                <VcIcon
                  :icon="accessOf(p).emergency ? 'lucide-siren' : 'lucide-key-round'"
                  size="s"
                />
                <span>
                  <b>{{ p.number }}</b> · {{ guardSummary(p) }}
                  <span class="sp-note">{{
                    t("SECURITY_POSTURE.APPROVALS.GUARD_ACCESS_LINE", { by: p.decidedBy ?? "—", date: formatDateTime(p.expiresDate) })
                  }}</span>
                </span>
              </li>
            </ul>
          </template>
        </section>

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

        <!-- one card per request: the same reason and end date for several findings of one check is decided once -->
        <article
          v-for="{ r, items } in riskGroups"
          :key="r.id"
          class="sp-card sp-approval"
        >
          <header class="sp-approval__header">
            <div>
              <h4 v-if="items.length === 1">{{ t("SECURITY_POSTURE.APPROVALS.ACCEPT_RISK_TITLE", { title: r.findingTitle }) }}</h4>
              <h4 v-else>{{ t("SECURITY_POSTURE.APPROVALS.ACCEPT_RISK_TITLE_MANY", { control: r.controlId, count: items.length }) }}</h4>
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
            <template v-if="items.length > 1">
              <dt>{{ t("SECURITY_POSTURE.APPROVALS.FINDINGS") }}</dt>
              <dd>
                <ul class="sp-approval__list">
                  <li
                    v-for="x in items"
                    :key="x.id"
                  >
                    {{ x.findingTitle }}
                  </li>
                </ul>
              </dd>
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
              @click="approveRisks(items)"
              >{{ items.length === 1 ? t("SECURITY_POSTURE.APPROVALS.ACCEPT_THE_RISK") : t("SECURITY_POSTURE.APPROVALS.ACCEPT_THE_RISK_MANY", { count: items.length }) }}</VcButton
            >
            <VcButton
              variant="outline"
              icon="lucide-x"
              @click="rejectRisks(items)"
              >{{ items.length === 1 ? t("SECURITY_POSTURE.APPROVALS.REJECT") : t("SECURITY_POSTURE.APPROVALS.REJECT_MANY", { count: items.length }) }}</VcButton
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
                  <td
                    class="sp-nowrap"
                    :data-label="t('SECURITY_POSTURE.APPROVALS.COL_REQUEST')"
                  >
                    {{ d.label }}
                  </td>
                  <td :data-label="t('SECURITY_POSTURE.APPROVALS.COL_CHANGE')">{{ d.what }}</td>
                  <td :data-label="t('SECURITY_POSTURE.APPROVALS.COL_STATE')">
                    <VcStatus :variant="d.variant">{{ d.state }}</VcStatus>
                  </td>
                  <td
                    class="sp-nowrap"
                    :data-label="t('SECURITY_POSTURE.APPROVALS.COL_DECIDED_BY')"
                  >
                    {{ d.by ?? "—" }}
                  </td>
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
import { notification, useBlade, usePermissions, usePopup, useUser, type IBladeToolbar } from "@vc-shell/framework";
import { VcBanner, VcBlade, VcButton, VcContainer, VcIcon, VcStatus } from "@vc-shell/framework/ui";
import { computed, onMounted, ref } from "vue";
import EmptyState from "../components/EmptyState.vue";
import { api, GUARD_MODE_REQUEST, type ChangeRequest, type GuardRequest, type RiskAcceptance } from "../api";
import { changeVariant, daysUntil, evidenceLabel, evidenceValue, formatDate, formatDateTime, relative, severityVariant, STATE_LABELS } from "../format";
import { accessOf, requestSummary, sameUser } from "../guard-format";
import { t } from "../i18n";
import { useRefreshOnReturn } from "../refresh-on-return";

defineBlade({ url: "/security-approvals", name: "SecurityPostureApprovals", isWorkspace: true, permissions: ["security-posture:read"] });

const { openBlade } = useBlade();
const { hasAccess } = usePermissions();
const { user } = useUser();
const { showConfirmation } = usePopup();

const changes = ref<ChangeRequest[]>([]);
const risks = ref<RiskAcceptance[]>([]);
const guard = ref<GuardRequest[]>([]);
// false while the Guard API isn't there (older module on the server) or failed: the rest of the page still works
const guardLoaded = ref(false);
const loading = ref(false);
const busyId = ref<string>();

const canApprove = computed(() => hasAccess("security-posture:approve"));
const pendingChanges = computed(() => changes.value.filter((c) => c.state === "PendingApproval"));
const pendingRisks = computed(() => risks.value.filter((r) => r.state === "Pending"));
/** pending acceptances asked together: the same check, person, reason and end date */
const riskGroups = computed(() => {
  const groups = new Map<string, { r: RiskAcceptance; items: RiskAcceptance[] }>();
  for (const r of pendingRisks.value) {
    const key = [r.controlId, r.requestedBy, r.reason, r.compensatingControl ?? "", r.expiresDate].join("\u0001");
    const group = groups.get(key) ?? { r, items: [] };
    group.items.push(r);
    groups.set(key, group);
  }
  return [...groups.values()];
});
/** how risky the operation is: privilege changes first */
const RISKS: Record<string, { key: string; tone: "danger" | "warning" | "info"; rank: number }> = {
  "user.changing": { key: "RISK_ACCOUNT", tone: "danger", rank: 0 },
  "role.changing": { key: "RISK_ROLE", tone: "danger", rank: 0 },
  "user.impersonating": { key: "RISK_IMPERSONATION", tone: "danger", rank: 0 },
  access: { key: "RISK_ACCESS", tone: "danger", rank: 0 },
  [GUARD_MODE_REQUEST]: { key: "RISK_MODE", tone: "danger", rank: 1 },
  "apikey.saving": { key: "RISK_APIKEY", tone: "warning", rank: 2 },
  "oauthapp.saving": { key: "RISK_OAUTH", tone: "warning", rank: 2 },
  "setting.saving": { key: "RISK_SETTING", tone: "warning", rank: 3 },
  "module.changing": { key: "RISK_MODULE", tone: "warning", rank: 3 },
};
function guardRisk(g: GuardRequest) {
  const risk = RISKS[g.kind === "access" || g.kind === GUARD_MODE_REQUEST ? g.kind : (g.operation ?? "")];
  return risk ? { label: t(`SECURITY_POSTURE.APPROVALS.${risk.key}`), tone: risk.tone, rank: risk.rank } : { label: t("SECURITY_POSTURE.APPROVALS.RISK_OTHER"), tone: "info" as const, rank: 4 };
}

/** fields the server adds to explain a request, not changes in themselves */
const DERIVED = new Set(["state", "privileged", "ownerPrivileged", "addedRoles", "addedPrivilegedPermissions", "securityNames", "guardNames", "action"]);
const fieldLabel = (key: string) => {
  const label = evidenceLabel(key);
  return label.charAt(0).toUpperCase() + label.slice(1);
};
const show = (v: unknown) => (v === "" || v === null || v === undefined ? "—" : evidenceValue(v));
/** what changes: a list gets "+ added" and "− removed", a value "before → after" */
function guardDiff(g: GuardRequest) {
  // access: the heading already says who and for how long ("Access for alice for 4 h"); the reason follows it
  if (g.kind === "access" || g.kind === GUARD_MODE_REQUEST) return [];
  const before = (g.old ?? {}) as Record<string, unknown>;
  const after = (g.new ?? {}) as Record<string, unknown>;
  const rows: { key: string; label: string; from?: string; to: string }[] = [];
  for (const key of new Set([...Object.keys(before), ...Object.keys(after)])) {
    if (DERIVED.has(key) || JSON.stringify(before[key]) === JSON.stringify(after[key])) continue;
    const a = before[key];
    const b = after[key];
    if (Array.isArray(a) || Array.isArray(b)) {
      const parts = listChanges(a, b);
      if (parts.length) rows.push({ key, label: fieldLabel(key), to: parts.join(", ") });
    } else {
      rows.push({ key, label: fieldLabel(key), from: show(a), to: show(b) });
    }
  }
  return rows;
}

/** a list's changes: "+ added" first, then "− removed"; a side that isn't a list counts as empty */
function listChanges(a: unknown, b: unknown): string[] {
  const was = (Array.isArray(a) ? a : []).map(String);
  const now = (Array.isArray(b) ? b : []).map(String);
  return [...now.filter((x) => !was.includes(x)).map((x) => `+ ${x}`), ...was.filter((x) => !now.includes(x)).map((x) => `− ${x}`)];
}


function requestExpires(g: GuardRequest) {
  const days = daysUntil(g.expiresDate);
  if (days === undefined) return "";
  return days <= 0 ? t("SECURITY_POSTURE.APPROVALS.REQUEST_EXPIRES_TODAY") : t("SECURITY_POSTURE.APPROVALS.REQUEST_EXPIRES", { days });
}

const pendingGuard = computed(() =>
  guard.value
    .filter((g) => g.state === "Pending")
    .sort((a, b) => guardRisk(a).rank - guardRisk(b).rank || a.createdDate.localeCompare(b.createdDate)),
);
/** waiting for you first; what you asked for yourself is listed apart, without buttons */
const guardGroups = computed(() =>
  [
    { key: "decide", title: t("SECURITY_POSTURE.APPROVALS.FOR_YOU"), items: pendingGuard.value.filter((g) => !sameUser(g.requestedBy, user.value?.userName)) },
    { key: "mine", title: t("SECURITY_POSTURE.APPROVALS.YOUR_REQUESTS"), items: pendingGuard.value.filter((g) => sameUser(g.requestedBy, user.value?.userName)) },
  ].filter((group) => group.items.length),
);
// approved access runs until it ends; an approved mode request applies at once
const runningAccess = computed(() =>
  guard.value.filter((g) => g.state === "Approved" && g.kind === "access" && !!g.expiresDate && new Date(g.expiresDate).getTime() > Date.now()),
);
const pendingCount = computed(() => pendingChanges.value.length + pendingRisks.value.length + pendingGuard.value.length);
const guardSummary = (g: GuardRequest) => requestSummary(g);
const GUARD_STATES: Record<string, { label: string; variant: "success" | "danger" | "info" | "warning" }> = {
  Approved: { label: "SECURITY_POSTURE.APPROVALS.GUARD_STATE_APPROVED", variant: "success" },
  Rejected: { label: "SECURITY_POSTURE.APPROVALS.GUARD_STATE_REJECTED", variant: "danger" },
  Used: { label: "SECURITY_POSTURE.APPROVALS.GUARD_STATE_USED", variant: "info" },
  Expired: { label: "SECURITY_POSTURE.APPROVALS.GUARD_STATE_EXPIRED", variant: "warning" },
  Revoked: { label: "SECURITY_POSTURE.APPROVALS.GUARD_STATE_REVOKED", variant: "info" },
};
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
    ...guard.value
      .filter((g) => g.state !== "Pending" && g.decidedBy)
      .map((g) => ({
        id: g.id, at: g.decidedDate ?? g.createdDate, label: g.number, what: guardSummary(g),
        state: GUARD_STATES[g.state] ? t(GUARD_STATES[g.state].label) : g.state, variant: GUARD_STATES[g.state]?.variant ?? "info", by: g.decidedBy,
      })),
  ]
    .sort((a, b) => (b.at ?? "").localeCompare(a.at ?? ""))
    .slice(0, 15),
);

const isMine = (name: string) => !!name && name === user.value?.userName;

async function load() {
  loading.value = true;
  try {
    const [c, r, g] = await Promise.all([api.changes(), api.risks(), api.guardRequests({ take: 50 }).catch(() => undefined)]);
    changes.value = c.results;
    risks.value = r.results;
    guard.value = g?.results ?? [];
    guardLoaded.value = !!g;
  } catch (error) {
    notification.error(t("SECURITY_POSTURE.APPROVALS.LOAD_FAILED", { error: (error as Error).message }));
  } finally {
    loading.value = false;
  }
}

async function decide(id: string, action: () => Promise<{ state: string }>, done: (state: string, result: unknown) => string) {
  busyId.value = id;
  try {
    const result = await action();
    notification.success(done(result.state, result));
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
/** decides every acceptance of a group, one after another; stops at the first refusal and says how far it got */
async function decideRisks(items: RiskAcceptance[], action: (id: string) => Promise<RiskAcceptance>, done: string) {
  busyId.value = items[0].id;
  let decided = 0;
  try {
    for (const r of items) {
      await action(r.id);
      decided++;
    }
    notification.success(done);
  } catch (error) {
    notification.error(decided ? t("SECURITY_POSTURE.APPROVALS.PARTLY_DECIDED", { decided, count: items.length, error: (error as Error).message }) : (error as Error).message);
  } finally {
    busyId.value = undefined;
    await load();
  }
}
const approveRisks = (items: RiskAcceptance[]) =>
  decideRisks(items, (id) => api.approveRisk(id), items.length === 1 ? t("SECURITY_POSTURE.APPROVALS.RISK_ACCEPTED") : t("SECURITY_POSTURE.APPROVALS.RISKS_ACCEPTED", { count: items.length }));
const rejectRisks = (items: RiskAcceptance[]) => decideRisks(items, (id) => api.rejectRisk(id), t("SECURITY_POSTURE.APPROVALS.REJECTED"));

function guardApproved(request: GuardRequest): string {
  if (request.kind === GUARD_MODE_REQUEST) return t("SECURITY_POSTURE.APPROVALS.GUARD_MODE_APPROVED");
  return t("SECURITY_POSTURE.APPROVALS.GUARD_APPROVED", { users: accessOf(request).users.join(", ") || request.requestedBy, date: formatDateTime(request.expiresDate) });
}
const approveGuard = (g: GuardRequest) => decide(g.id, () => api.approveGuardRequest(g.id), (_, result) => guardApproved(result as GuardRequest));
const rejectGuard = (id: string) => decide(id, () => api.rejectGuardRequest(id), () => t("SECURITY_POSTURE.APPROVALS.REJECTED"));

/** the requester takes back their own waiting request */
async function withdrawGuard(g: GuardRequest) {
  if (!(await showConfirmation(t("SECURITY_POSTURE.APPROVALS.WITHDRAW_CONFIRM", { number: g.number })))) return;
  await decide(g.id, () => api.withdrawGuardRequest(g.id), () => t("SECURITY_POSTURE.APPROVALS.WITHDRAWN", { number: g.number }));
}

function openGuard() {
  openBlade({ name: "SecurityPostureGuard", isWorkspace: true });
}

function openFinding(id: string) {
  openBlade({ name: "SecurityPostureFinding", param: id });
}

const toolbar = computed<IBladeToolbar[]>(() => [
]);

onMounted(load);

useRefreshOnReturn(load);
</script>

<style lang="scss">
@use "../styles/shared";

.sp-approval__list {
  margin: 0;
  padding-inline-start: 18px;
}

.sp-approval {
  &__header {
    display: flex;
    justify-content: space-between;
    gap: 8px 12px;
    align-items: flex-start;
    // a long summary takes the row; the badge or points move under it instead of being squeezed
    flex-wrap: wrap;

    > div {
      flex: 1 1 220px;
      min-width: 0;
      overflow-wrap: anywhere;
    }

    > :not(div) {
      flex: none;
    }
  }

  &__points {
    font-weight: 700;
    color: var(--color-success-600, #357a50);
    white-space: nowrap;
  }
}

.sp-approvals-intro {
  margin: 0;
  font-size: 13px;
  color: var(--neutrals-600, #4b5563);
}

.sp-guard-requests {
  .sp-approval {
    background: var(--bg-subtle, #fafafa);
  }
}

// a guard request: the risk colour on the left edge, what changes, then one meta line
.sp-gr {
  display: flex;
  flex-direction: column;
  gap: 8px;
  border-inline-start: 3px solid var(--neutrals-300, #d1d5db);

  &--danger {
    border-inline-start-color: var(--color-danger-500, #ef4444);
  }

  &--warning {
    border-inline-start-color: var(--color-warning-500, #f59e0b);
  }

  > * {
    margin: 0;
  }

  &__diff {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: 13px;

    li {
      display: grid;
      grid-template-columns: minmax(110px, 30%) minmax(0, 1fr);
      gap: 2px 12px;
      overflow-wrap: anywhere;

      @container (max-width: 480px) {
        grid-template-columns: minmax(0, 1fr);
      }
    }
  }

  &__field {
    color: var(--neutrals-500, #6b7280);
  }

  &__arrow {
    margin: 0 6px;
    color: var(--neutrals-400, #9ca3af);
  }

  &__footer {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 8px 16px;

    > * {
      margin: 0;
    }

    .sp-note {
      flex: 1 1 240px;
      min-width: 0;
    }
  }

  // your own request: the note, then Withdraw at the end of the row
  &__mine {
    flex: 1 1 100%;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px 12px;

    > * {
      margin: 0;
    }
  }

  &__reason {
    font-size: 13px;
    overflow-wrap: anywhere;

    .sp-gr__field {
      margin-inline-end: 6px;
    }
  }
}

.sp-nowrap {
  white-space: nowrap;
}

.sp-guard-running {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 8px;
  font-size: 13px;

  li {
    display: grid;
    grid-template-columns: 18px minmax(0, 1fr);
    gap: 8px;
    align-items: start;
    overflow-wrap: anywhere;
  }

  .sp-note {
    display: block;
  }
}
</style>
