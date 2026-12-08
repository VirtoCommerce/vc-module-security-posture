// REST client of /api/security-posture. Same-origin fetch: the Backoffice cookie authenticates the calls.

export type Severity = "Low" | "Medium" | "High" | "Critical";
export type FindingState = "Open" | "InProgress" | "FixProposed" | "Fixed" | "Resolved" | "RiskAccepted" | "FalsePositive" | "Regressed";
export type RemediationKind = "Automatic" | "Guided" | "Hosting";

export interface FrameworkRef {
  framework: string;
  ref: string;
}

export interface Finding {
  id: string;
  controlId: string;
  title: string;
  category: string;
  severity: Severity;
  assetType: string;
  assetKey: string;
  assetName: string;
  state: FindingState;
  ownerId?: string;
  ownerName?: string;
  dueDate?: string;
  firstSeenDate: string;
  lastSeenDate: string;
  resolvedDate?: string;
  remediationKind: RemediationKind;
  detail?: string;
  evidence: Record<string, unknown>;
  frameworks: FrameworkRef[];
  advisoryIds: string[];
  exploited: boolean;
  externalKey?: string;
  externalUrl?: string;
  regressionCount: number;
  isOpen: boolean;
  isPastDue: boolean;
}

export interface Control {
  id: string;
  title: string;
  description?: string;
  category: string;
  severity: string;
  frameworks: FrameworkRef[];
  appliesTo: { asset: string; environments: string[]; whenModule?: string };
  check: { facts: string[]; cel?: string; kind?: string };
  remediation: { kind: string; guidance?: string; risk?: string; action?: { type: string; name?: string; value?: unknown } };
  /** whom the fix affects; empty when the pack doesn't say */
  impact?: "none" | "admins" | "everyone";
  /** open findings of these controls together with this one are worse than each alone */
  worseWith?: { control: string; text: string }[];
  packId: string;
  packVersion: string;
}

/** who holds the Security Posture roles (administrators aren't counted) */
export interface SecurityRoleCounts {
  officers: number;
  approvers: number;
  separateApprover: boolean;
  rolesWithManageAndApprove: number;
}

/** approval rights for a while (a preview feature): fixes, risk acceptances up to 30 days, medium and low Guard requests */
export interface ApproverGrant {
  id: string;
  userId: string;
  userName: string;
  validUntil: string;
  reason: string;
  grantedBy: string;
  createdDate: string;
}

export interface SetupStatus {
  roles: SecurityRoleCounts;
  activeGrants: number;
  canApprove: boolean;
  myGrant?: ApproverGrant;
}

export interface FindingEvent {
  id: string;
  type: string;
  fromState?: FindingState;
  toState?: FindingState;
  actor: string;
  actorType: "User" | "Agent" | "System";
  client?: string;
  comment?: string;
  createdDate: string;
}

export interface ChangeRequest {
  id: string;
  number: string;
  findingId: string;
  controlId: string;
  title: string;
  actionType: string;
  targetName: string;
  targetObjectType?: string;
  targetObjectId?: string;
  beforeValue?: string;
  afterValue?: string;
  blastRadius?: string;
  risk?: string;
  scoreGain: number;
  state: "PendingApproval" | "Approved" | "Applied" | "Verified" | "Failed" | "Rejected" | "RolledBack" | "Expired";
  requestedBy: string;
  requestedVia?: string;
  approvedBy?: string;
  decidedDate?: string;
  appliedDate?: string;
  reason?: string;
  error?: string;
  createdDate: string;
}

export interface RiskAcceptance {
  id: string;
  findingId: string;
  controlId: string;
  findingTitle: string;
  severity: Severity;
  reason: string;
  compensatingControl?: string;
  expiresDate: string;
  state: "Pending" | "Approved" | "Rejected" | "Expired" | "Revoked";
  requestedBy: string;
  approvedBy?: string;
  decidedDate?: string;
  createdDate: string;
}

export interface Advisory {
  id: string;
  summary: string;
  severity: Severity;
  packageName: string;
  introduced?: string;
  fixed?: string;
  exploited: boolean;
  url?: string;
}

export interface FindingDetails {
  finding: Finding;
  control?: Control;
  events: FindingEvent[];
  changes: ChangeRequest[];
  riskAcceptances: RiskAcceptance[];
  advisories: Advisory[];
  points: number;
  canAutoFix: boolean;
}

export interface CategoryScore {
  category: string;
  score: number;
  open: number;
  critical: number;
  pointsToGain: number;
  controls: number;
}

export interface PostureAction {
  findingId: string;
  controlId: string;
  title: string;
  severity: Severity;
  assetName: string;
  points: number;
  remediationKind: RemediationKind;
  state: FindingState;
  dueDate?: string;
  ownerName?: string;
  regressed: boolean;
  pastDue: boolean;
}

export interface Assessment {
  id: string;
  trigger: string;
  state: string;
  score: number;
  passed: number;
  failed: number;
  errors: number;
  openedFindings: number;
  resolvedFindings: number;
  regressedFindings: number;
  createdDate: string;
  completedDate?: string;
  createdBy?: string;
  error?: string;
  scoreByCategory?: Record<string, number>;
}

export interface RequirementCoverage {
  ref: string;
  controlIds: string[];
  status: "Passing" | "Failing" | "Accepted";
}

export interface FrameworkCoverage {
  framework: string;
  title: string;
  requirements: number;
  passing: number;
  failing: number;
  accepted: number;
  verified: boolean;
  items: RequirementCoverage[];
}

export interface PostureSummary {
  /** the "Preview features" setting */
  previewFeatures?: boolean;
  score: number;
  scoreDelta: number;
  target: number;
  environment: string;
  scenarioId?: string;
  lastAssessment?: Assessment;
  openBySeverity: Record<Severity, number>;
  openTotal: number;
  regressed: number;
  pastDue: number;
  meanHoursToResolve?: number;
  controlsPassing: number;
  controlsEvaluated: number;
  categories: CategoryScore[];
  topActions: PostureAction[];
  trend: { date: string; score: number }[];
  pendingChanges: number;
  pendingRiskAcceptances: number;
  expiringExceptions: number;
  ruleUpdatesWaiting: number;
  frameworks: FrameworkCoverage[];
}

export interface RuleSource {
  id?: string;
  name: string;
  kind: "Builtin" | "LocalFolder" | "Feed" | "GitHubRepository" | "GitHubAdvisories" | "Osv" | "Kev";
  location?: string;
  path?: string;
  ref?: string;
  hasToken?: boolean;
  token?: string;
  enabled: boolean;
  autoActivate: boolean;
  priority: number;
  isSystem?: boolean;
  lastCheckedDate?: string;
  lastStatus?: string;
  lastCheckSucceeded?: boolean;
  /** who last saved the source's settings (read-only); that person can't activate its packs */
  configuredBy?: string;
  createdBy?: string;
  createdDate?: string;
  modifiedBy?: string;
  modifiedDate?: string;
}

export interface PackDiff {
  added: string[];
  changed: string[];
  changeNotes?: string[];
  removed: string[];
  /** VC- controls of an organization pack: never run, the built-in ones stay */
  ignored?: string[];
  findingsToOpen: number;
  findingsToClose: number;
  scoreBefore: number;
  scoreAfter: number;
  previousVersion?: string;
}

export interface RulePackVersion {
  id: string;
  sourceId: string;
  sourceName: string;
  packId: string;
  version: string;
  title: string;
  publisher?: string;
  sha256: string;
  state: "Staged" | "Active" | "Superseded" | "Rejected" | "Dismissed";
  controlCount: number;
  content?: string;
  diff?: PackDiff;
  activatedDate?: string;
  activatedBy?: string;
  rejectReason?: string;
  createdDate: string;
  createdBy?: string;
}

export interface EvidencePack {
  id: string;
  framework: string;
  periodFrom: string;
  periodTo: string;
  sha256: string;
  previousSha256?: string;
  controlCount: number;
  passingControls: number;
  findings: number;
  exceptions: number;
  createdDate: string;
  createdBy?: string;
}

export interface EmulatorStep {
  taskId: string;
  title: string;
  uiPath: string[];
  mcpPath: string[];
  prompt?: string;
}

export interface EmulatorScenario {
  id: string;
  title: string;
  description: string;
  persona?: string;
  tasks: string[];
  steps: EmulatorStep[];
}

export interface EmulatorState {
  enabled: boolean;
  activeScenarioId?: string;
  scenarios: EmulatorScenario[];
}

export interface TaskMetric {
  taskId: string;
  iteration?: string;
  device?: string;
  channel?: string;
  runs: number;
  averageClicks: number;
  averageSeconds: number;
  budget: number;
}

export interface SearchResult<T> {
  totalCount: number;
  results: T[];
}

export interface FindingSearch {
  keyword?: string;
  controlId?: string;
  categories?: string[];
  severities?: Severity[];
  states?: FindingState[];
  onlyOpen?: boolean;
  pastDue?: boolean;
  /** the owner's user id */
  ownerId?: string;
  skip?: number;
  take?: number;
  sort?: string;
}

// Security Guard (docs/security-guard.md). Enums come as their names; a level may also come as its number (the 403
// problem response carries "level": 1), so screens read it through guardLevelIndex().
export type GuardLevel = "Observe" | "Guarded" | "Strict" | "Lockdown";
export type GuardAction = "Allow" | "Notify" | "RequireApproval" | "Block";
export type GuardRequestState = "Pending" | "Approved" | "Rejected" | "Used" | "Expired";

export const GUARD_LEVELS: GuardLevel[] = ["Observe", "Guarded", "Strict", "Lockdown"];
export const GUARD_ACTIONS: GuardAction[] = ["Block", "RequireApproval", "Notify", "Allow"];
export const GUARD_OPERATIONS = [
  "user.changing",
  "user.password",
  "role.changing",
  "apikey.saving",
  "oauthapp.saving",
  "module.changing",
  "setting.saving",
  "user.impersonating",
  "user.signin",
] as const;

/** 0..3 for a level given by name or by number; 1 (Guarded, the default) when it can't be read. */
export function guardLevelIndex(level: GuardLevel | number | string | undefined | null): number {
  if (typeof level === "number") return Math.max(0, Math.min(3, level));
  const index = GUARD_LEVELS.findIndex((l) => l.toLowerCase() === String(level ?? "").toLowerCase());
  return index < 0 ? 1 : index;
}

export interface GuardRule {
  id: string;
  title: string;
  description?: string;
  on: string;
  when?: string;
  severity?: string;
  /** keys "0".."3"; a missing level falls back to the nearest lower one, then Notify */
  actions: Record<string, GuardAction>;
  packId?: string;
  packVersion?: string;
}

export interface GuardRequest {
  id: string;
  number: string;
  kind: "operation" | "level" | "custom" | string;
  operation?: string;
  ruleId?: string;
  ruleTitle?: string;
  summary?: string;
  targetKey?: string;
  targetName?: string;
  requestedBy: string;
  client?: string;
  state: GuardRequestState;
  decidedBy?: string;
  decidedDate?: string;
  comment?: string;
  expiresDate?: string;
  usedDate?: string;
  level?: GuardLevel | number;
  old?: Record<string, unknown>;
  new?: Record<string, unknown>;
  createdDate: string;
  createdBy?: string;
  modifiedDate?: string;
}

export interface GuardEvent {
  id: string;
  createdDate: string;
  operation: string;
  action: GuardAction;
  level: GuardLevel | number;
  ruleId?: string;
  ruleTitle?: string;
  severity?: string;
  actor?: string;
  client?: string;
  ipAddress?: string;
  targetKey?: string;
  targetName?: string;
  summary?: string;
  requestId?: string;
  permitId?: string;
  afterTheFact: boolean;
  /** why it was let through without a rule: "break-glass", "trusted client", "permit" */
  reason?: string;
}

export interface GuardStatus {
  level: GuardLevel | number;
  lockdownUntil?: string;
  breakGlassUsers: string[];
  trustedClients: string[];
  permitMinutes: number;
  /** default lockdown length from settings; not in the contract yet, so screens fall back to 24 */
  lockdownHours?: number;
  rules: GuardRule[];
  pendingRequests: number;
  /** last 7 days by action name (Notify, RequireApproval, Block) */
  lastWeek: Partial<Record<GuardAction, number>>;
  pendingLevelRequest?: GuardRequest | null;
  /** custom mode: each listed rule does the chosen action, the others their Guarded action; off in lockdown */
  customMode?: boolean;
  /** the operator's action per rule in custom mode; rule ids may come in any case */
  customActions?: GuardRuleAction[];
  /** custom rules that weaken a rule, waiting for a second person (kind "custom") */
  pendingCustomRequest?: GuardRequest | null;
  /** guard events of the last 7 days per rule; rule ids may come in any case */
  lastWeekByRule?: { ruleId: string; count: number }[];
}

export interface GuardRuleAction {
  ruleId: string;
  action: GuardAction;
}

/** PUT guard/custom: custom mode on or off and the action per rule (Allow is not accepted). */
export interface GuardCustomRequest {
  enabled: boolean;
  actions: GuardRuleAction[];
  comment?: string;
}

/** The answer of a platform settings save: saved, sent for approval by Security Guard, or refused. */
export interface SettingsSaveResult {
  ok: boolean;
  /** Security Guard stopped the save and created this request (GR-xxxx) */
  requestNumber?: string;
  message?: string;
}

export interface GuardEventSearch {
  keyword?: string;
  actions?: GuardAction[];
  operation?: string;
  since?: string;
  skip?: number;
  take?: number;
}

export interface GuardRequestSearch {
  states?: GuardRequestState[];
  requestedBy?: string;
  skip?: number;
  take?: number;
}

export interface GuardLevelChange {
  level: GuardLevel;
  comment?: string;
  /** lockdown only: hours until it ends on its own */
  hours?: number;
}

const BASE = "/api/security-posture";

/** "?name=value" for a value that is set, "" otherwise. */
function query(name: string, value?: string): string {
  return value ? "?" + name + "=" + encodeURIComponent(value) : "";
}

// Server errors can carry a whole exception with its stack trace; people get one readable sentence.
function readableError(message: string): string {
  if (/too many clients|transient failure|timeout expired/i.test(message)) {
    return "The platform's database is busy right now. Try again in a minute.";
  }
  const first = message.split(/ ---> |\r?\n| at [A-Z][\w.]+\(/)[0].replace(/^An exception occurred while processing the request \[[^\]]+\]:\s*/, "");
  return first.length > 240 ? first.slice(0, 237) + "…" : first;
}

// Called after a request that changed something (approve, request a fix, assign…), so the menu badges follow at once
// instead of at the shell's next minute. Searches are POST too and change nothing; they don't call it.
export const changeListeners: { notify: () => void } = { notify: () => undefined };

// A request that hangs (for example one sent while the platform restarts) ends with an error the page can show.
const TIMEOUT_MS = 30_000;

async function request<T>(method: string, url: string, body?: unknown): Promise<T> {
  let response: Response;
  try {
    response = await fetch(BASE + url, {
      method,
      credentials: "same-origin",
      headers: body === undefined ? { Accept: "application/json" } : { "Content-Type": "application/json", Accept: "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (error) {
    if ((error as Error).name === "TimeoutError") {
      throw new Error("The platform didn't answer in 30 seconds. Try again.");
    }
    throw error;
  }
  const text = await response.text();
  if (!response.ok) {
    let message = text;
    let guarded = false;
    try {
      const problem = JSON.parse(text) as { message?: string; detail?: string; requestNumber?: string };
      message = problem.message ?? problem.detail ?? text;
      // Security Guard's 403 already is one sentence written for people ("Request GR-0007 is waiting…"): keep it whole
      guarded = !!problem.requestNumber;
    } catch {
      // not JSON
    }
    throw new Error((guarded ? message : readableError(message)) || `${response.status} ${response.statusText}`);
  }
  if (method !== "GET" && !url.split("?")[0].endsWith("/search") && !url.startsWith("/ux/")) {
    changeListeners.notify();
  }
  return (text ? JSON.parse(text) : undefined) as T;
}

// The platform serializes with camel-cased dictionary keys ("high", "identityAccess"); maps keyed by an enum get their names back.
function pascalKeys<T extends Record<string, number>>(map: T | undefined): T {
  const result: Record<string, number> = {};
  for (const [key, value] of Object.entries(map ?? {})) {
    result[key.charAt(0).toUpperCase() + key.slice(1)] = value;
  }
  return result as T;
}

function withGuardKeys(status: GuardStatus): GuardStatus {
  return { ...status, lastWeek: pascalKeys(status.lastWeek as Record<string, number>) as GuardStatus["lastWeek"] };
}

/** Saves platform settings (POST /api/platform/settings). Never throws for a 4xx: Security Guard answers 403 with
 * requestNumber when the change went to a second person, or with a message when it refused it. */
async function saveSettings(entries: { name: string; value: string }[]): Promise<SettingsSaveResult> {
  let response: Response;
  try {
    response = await fetch("/api/platform/settings", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(entries),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (error) {
    return { ok: false, message: (error as Error).name === "TimeoutError" ? "The platform didn't answer in 30 seconds. Try again." : (error as Error).message };
  }
  if (response.ok) {
    changeListeners.notify();
    return { ok: true };
  }
  const text = await response.text().catch(() => "");
  let problem: { message?: string; detail?: string; title?: string; requestNumber?: string } = {};
  try {
    problem = JSON.parse(text);
  } catch {
    // not JSON
  }
  if (problem.requestNumber) {
    changeListeners.notify();
    return { ok: false, requestNumber: problem.requestNumber, message: problem.message ?? problem.detail };
  }
  const message = problem.message ?? problem.detail ?? problem.title ?? text;
  return { ok: false, message: message ? readableError(message) : `${response.status} ${response.statusText}` };
}

function withEnumKeys(assessment: Assessment): Assessment {
  return { ...assessment, scoreByCategory: pascalKeys(assessment.scoreByCategory) };
}

export const api = {
  summary: async () => {
    const summary = await request<PostureSummary>("GET", "/summary");
    return {
      ...summary,
      openBySeverity: pascalKeys(summary.openBySeverity),
      lastAssessment: summary.lastAssessment ? withEnumKeys(summary.lastAssessment) : summary.lastAssessment,
    };
  },
  coverage: () => request<FrameworkCoverage[]>("GET", "/coverage"),
  runAssessment: () => request<Assessment>("POST", "/assessments"),
  assessments: (skip = 0, take = 20) => request<SearchResult<Assessment>>("GET", `/assessments?skip=${skip}&take=${take}`),
  /** two scans by id; without ids, the latest completed scan against the one before it */
  compare: (from?: string, to?: string) =>
    request<{ from?: Assessment; to: Assessment; newlyFailing: { controlId: string; assetName: string }[]; newlyPassing: { controlId: string; assetName: string }[]; scoreChange: number }>(
      "GET",
      "/assessments/compare" + (to ? `?to=${encodeURIComponent(to)}` + (from ? `&from=${encodeURIComponent(from)}` : "") : ""),
    ),
  findings: (criteria: FindingSearch) => request<SearchResult<Finding>>("POST", "/findings/search", criteria),
  finding: (id: string) => request<FindingDetails>("GET", `/findings/${id}`),
  assign: (id: string, body: { ownerId?: string; ownerName?: string; dueDate?: string; comment?: string }) => request<Finding>("POST", `/findings/${id}/assign`, body),
  falsePositive: (id: string, comment?: string) => request<Finding>("POST", `/findings/${id}/false-positive`, { comment }),
  reopen: (id: string, comment?: string) => request<Finding>("POST", `/findings/${id}/reopen`, { comment }),
  fixPreview: (id: string) => request<ChangeRequest>("GET", `/findings/${id}/fix-preview`),
  proposeFix: (findingId: string, reason?: string) => request<ChangeRequest>("POST", "/changes", { findingId, reason }),
  changes: (states?: string[]) => request<SearchResult<ChangeRequest>>("POST", "/changes/search", { states, take: 50 }),
  approveChange: (id: string, comment?: string) => request<ChangeRequest>("POST", `/changes/${id}/approve`, { comment }),
  rejectChange: (id: string, comment?: string) => request<ChangeRequest>("POST", `/changes/${id}/reject`, { comment }),
  rollbackChange: (id: string) => request<ChangeRequest>("POST", `/changes/${id}/rollback`),
  requestRisk: (body: { findingId: string; reason: string; compensatingControl?: string; expiresDate: string }) => request<RiskAcceptance>("POST", "/risk-acceptances", body),
  risks: (states?: string[]) => request<SearchResult<RiskAcceptance>>("POST", "/risk-acceptances/search", { states, take: 50 }),
  approveRisk: (id: string, comment?: string) => request<RiskAcceptance>("POST", `/risk-acceptances/${id}/approve`, { comment }),
  rejectRisk: (id: string, comment?: string) => request<RiskAcceptance>("POST", `/risk-acceptances/${id}/reject`, { comment }),
  revokeRisk: (id: string) => request<RiskAcceptance>("POST", `/risk-acceptances/${id}/revoke`),
  controls: () => request<Control[]>("GET", "/controls"),
  sources: () => request<RuleSource[]>("GET", "/sources"),
  saveSource: (source: RuleSource) => request<RuleSource>("POST", "/sources", source),
  deleteSource: (id: string) => request<void>("DELETE", `/sources/${id}`),
  checkSource: (id: string) => request<RuleSource>("POST", `/sources/${id}/check`),
  packs: () => request<RulePackVersion[]>("GET", "/packs"),
  pack: (id: string) => request<RulePackVersion>("GET", `/packs/${id}`),
  activatePack: (id: string) => request<RulePackVersion>("POST", `/packs/${id}/activate`),
  dismissPack: (id: string, comment?: string) => request<RulePackVersion>("POST", `/packs/${id}/dismiss`, { comment }),
  saveCustomRule: (control: Partial<Control>) => request<RulePackVersion>("POST", "/rules/custom", control),
  setup: () => request<SetupStatus>("GET", "/setup"),
  approverGrants: () => request<{ results: ApproverGrant[] }>("GET", "/approver-grants").then((r) => r.results),
  grantApprover: (grant: { userId: string; days: number; reason: string }) => request<ApproverGrant>("POST", "/approver-grants", grant),
  revokeApprover: (id: string) => request<ApproverGrant>("POST", `/approver-grants/${id}/revoke`),
  testRule: (cel: string, asset?: string) => request<{ valid: boolean; error?: string; results: { asset: string; outcome: string }[] }>("POST", "/rules/test", { cel, asset }),
  advisories: () => request<Advisory[]>("GET", "/advisories"),
  evidence: () => request<EvidencePack[]>("GET", "/evidence"),
  createEvidence: (framework: string, from?: string, to?: string) => request<EvidencePack>("POST", "/evidence", { framework, from, to }),
  evidenceUrl: (id: string, format: string) => `${BASE}/evidence/${id}/export?format=${format}`,
  owners: (keyword?: string) => request<{ id: string; userName: string; email?: string }[]>("GET", "/owners" + query("keyword", keyword)),
  emulator: () => request<EmulatorState>("GET", "/emulator"),
  activateScenario: (id: string) => request<Assessment>("POST", `/emulator/scenarios/${id}/activate`),
  deactivateScenario: () => request<void>("POST", "/emulator/deactivate"),
  uxEvents: (events: unknown[]) => request<void>("POST", "/ux/events", events),
  uxMetrics: () => request<TaskMetric[]>("GET", "/ux/metrics"),
  resetUx: (iteration?: string) => request<void>("DELETE", "/ux/events" + query("iteration", iteration)),
  guardStatus: async () => withGuardKeys(await request<GuardStatus>("GET", "/guard/status")),
  /** raising applies at once; lowering returns the status with pendingLevelRequest set (waits for another person) */
  setGuardLevel: async (change: GuardLevelChange) => withGuardKeys(await request<GuardStatus>("PUT", "/guard/level", change)),
  /** stricter rules apply at once; weakening any rule (or leaving Strict/Lockdown) returns the status with pendingCustomRequest set */
  setCustom: async (change: GuardCustomRequest) => withGuardKeys(await request<GuardStatus>("PUT", "/guard/custom", change)),
  /** platform settings, e.g. SecurityPosture.Guard.BreakGlassUsers; see SettingsSaveResult */
  saveSettings,
  guardEvents: (criteria: GuardEventSearch) => request<SearchResult<GuardEvent>>("POST", "/guard/events/search", criteria),
  guardRequests: (criteria: GuardRequestSearch = {}) => request<SearchResult<GuardRequest>>("POST", "/guard/requests/search", { take: 50, ...criteria }),
  guardRequest: (id: string) => request<GuardRequest>("GET", `/guard/requests/${id}`),
  approveGuardRequest: (id: string, comment?: string) => request<GuardRequest>("POST", `/guard/requests/${id}/approve`, { comment }),
  rejectGuardRequest: (id: string, comment?: string) => request<GuardRequest>("POST", `/guard/requests/${id}/reject`, { comment }),
  guardRules: () => request<GuardRule[]>("GET", "/guard/rules"),
  /** signs out every backoffice user except break-glass accounts; the answer's shape isn't fixed yet, so read it with revokedCount() */
  revokeGuardSessions: () => request<number | { count?: number; revoked?: number; signedOut?: number } | undefined>("POST", "/guard/sessions/revoke"),
};

/** How many users sessions/revoke signed out, whichever shape the server answers with. */
export function revokedCount(answer: Awaited<ReturnType<typeof api.revokeGuardSessions>>): number | undefined {
  if (typeof answer === "number") return answer;
  return answer?.count ?? answer?.revoked ?? answer?.signedOut;
}
