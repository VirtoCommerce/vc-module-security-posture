// Data for the Security posture home (/security-posture), all from the module's API.
import { api, guardModeOf, type ApproverGrant, type GuardMode, type Control, type Finding, type GuardStatus, type PostureSummary, type RuleSource, type SecurityRoleCounts, type SetupStatus } from "../api";

export interface Me {
  id?: string;
  userName?: string;
  isAdministrator: boolean;
  permissions: string[];
}

export async function loadMe(): Promise<Me> {
  const r = await fetch("/api/platform/security/currentuser", { credentials: "same-origin" }).catch(() => undefined);
  const u = r?.ok ? await r.json() : undefined;
  return { id: u?.id, userName: u?.userName, isAdministrator: !!u?.isAdministrator, permissions: u?.permissions ?? [] };
}

export const can = (me: Me, permission: string) => me.isAdministrator || me.permissions.includes(permission);

// ---- What a fix means for people, and risks that are worse together ------------------------------------------------
// Both come from the rule packs: a control's impact (none, admins, everyone) and its worseWith list (Wiz-style "toxic
// combinations"). The built-in pairs have translated sentences; any other pair shows the pack's own text.

export type Impact = "none" | "admins" | "everyone";

export interface Combo {
  id: string;
  controls: [string, string];
  /** translation key of the sentence, for the built-in pairs */
  textKey?: string;
  /** the pack's own sentence */
  text: string;
}

const COMBO_KEYS: Record<string, string> = {
  "VC-APP-003|VC-IAM-004": "COMBO_SWAGGER_ADMIN",
  "VC-IAM-001|VC-IAM-003": "COMBO_PASSWORD_LOCKOUT",
  "VC-IAM-004|VC-MFA-001": "COMBO_ADMIN_MFA",
};

export function combosOf(controls: Control[]): Combo[] {
  const seen = new Set<string>();
  const list: Combo[] = [];
  for (const c of controls) {
    for (const w of c.worseWith ?? []) {
      const pair = [c.id, w.control].sort() as [string, string];
      const id = pair.join("|");
      if (seen.has(id)) continue;
      seen.add(id);
      list.push({ id, controls: [c.id, w.control], textKey: COMBO_KEYS[id], text: w.text });
    }
  }
  return list;
}

export const impactsOf = (controls: Control[]) => new Map(controls.filter((c) => c.impact).map((c) => [c.id, c.impact as Impact]));

// ---- Everything the home needs, in one load -------------------------------------------------------------------------

export interface HomeData {
  summary: PostureSummary;
  guard?: GuardStatus;
  sources: RuleSource[];
  open: Finding[];
  regressed: Finding[];
  mine: Finding[];
  pendingChanges: { id: string; number: string; title: string; requestedBy: string; createdDate: string }[];
  pendingRisks: { id: string; title: string; requestedBy: string; createdDate: string }[];
  pendingGuard: { id: string; number: string; title: string; requestedBy: string; createdDate: string }[];
  roles: SecurityRoleCounts;
  setup: SetupStatus;
  /** temporary approvers in force (preview features only) */
  grants: ApproverGrant[];
  combos: Combo[];
  impacts: Map<string, Impact>;
  me: Me;
}

const NO_SETUP: SetupStatus = { roles: { officers: 0, approvers: 0, separateApprover: false, rolesWithManageAndApprove: 0 }, activeGrants: 0, canApprove: false };

export const loadGrants = (previewFeatures: boolean) => (previewFeatures ? api.approverGrants().catch(() => [] as ApproverGrant[]) : Promise.resolve([] as ApproverGrant[]));

export async function loadHome(): Promise<HomeData> {
  const me = await loadMe();
  const [summary, guard, sources, open, regressed, mine, changes, risks, guardRequests, setup, controls] = await Promise.all([
    api.summary(),
    api.guardStatus().catch(() => undefined),
    api.sources().catch(() => [] as RuleSource[]),
    api.findings({ onlyOpen: true, take: 200 }).then((r) => r.results),
    api.findings({ states: ["Regressed"], take: 20 }).then((r) => r.results),
    me.id ? api.findings({ onlyOpen: true, ownerId: me.id, take: 50 }).then((r) => r.results) : Promise.resolve([] as Finding[]),
    api.changes(["PendingApproval"]).catch(() => ({ results: [] })),
    api.risks(["Pending"]).catch(() => ({ results: [] })),
    api.guardRequests({ states: ["Pending"], take: 100 }).catch(() => ({ results: [] })),
    api.setup().catch(() => NO_SETUP),
    api.controls().catch(() => [] as Control[]),
  ]);
  const grants = await loadGrants(!!summary.previewFeatures);
  return {
    summary,
    guard,
    sources,
    open,
    regressed,
    mine,
    pendingChanges: changes.results.map((c) => ({ id: c.id, number: c.number, title: c.title, requestedBy: c.requestedBy, createdDate: c.createdDate })),
    pendingRisks: risks.results.map((r) => ({ id: r.id, title: r.findingTitle, requestedBy: r.requestedBy, createdDate: r.createdDate })),
    pendingGuard: guardRequests.results.map((g) => ({ id: g.id, number: g.number, title: g.summary ?? g.targetName ?? g.operation ?? g.number, requestedBy: g.requestedBy, createdDate: g.createdDate })),
    roles: setup.roles,
    setup,
    grants,
    combos: combosOf(controls),
    impacts: impactsOf(controls),
    me,
  };
}

/** the mode in force; Observe when the Guard API is not there */
export const guardMode = (g?: GuardStatus): GuardMode => guardModeOf(g?.mode);
