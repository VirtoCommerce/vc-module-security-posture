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

export interface NotificationRecipient {
  /** empty for an address of the settings that belongs to no user */
  userName?: string;
  /** shown to people with security-posture:manage; masked or empty for others */
  email?: string;
  /** officer, approver, administrator (while nobody holds a role), setting */
  sources: string[];
}

/** the security emails: whether they can be sent and who receives them */
export interface NotificationsStatus {
  available: boolean;
  enabled: boolean;
  recipients: NotificationRecipient[];
}

export interface SetupStatus {
  roles: SecurityRoleCounts;
  canApprove: boolean;
  notifications?: NotificationsStatus;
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

export interface ScoreBreakdown {
  pointsEarned: number;
  pointsPossible: number;
  /** score points (0–100) that checks with only accepted risks hold back */
  heldByAcceptedRisks: number;
  acceptedRisks: number;
  acceptedChecks: number;
  nextAcceptanceExpiry?: string | null;
  heldByOther: number;
}

export interface PostureSummary {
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
  /** how the score is made and what accepted risks hold back; absent before the first assessment */
  scoreBreakdown?: ScoreBreakdown | null;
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
  skip?: number;
  take?: number;
  sort?: string;
}

// Security Guard (docs/specs/security-guard-modes.md). Enums come as their names; screens read the mode through
// guardModeOf(), which also takes a number (Off -1, Observe 0, Protect 1) or a name in any case.
export type GuardMode = "Off" | "Observe" | "Protect";
export type GuardAction = "Allow" | "Notify" | "RequireApproval" | "Block";
export type GuardRequestState = "Pending" | "Approved" | "Rejected" | "Used" | "Expired" | "Revoked";
/** what a rule does in Protect: the change needs access, or it is only recorded */
export type GuardProtect = "Access" | "Notify";

export const GUARD_MODES: GuardMode[] = ["Off", "Observe", "Protect"];
export const GUARD_ACTIONS: GuardAction[] = ["Block", "RequireApproval", "Notify", "Allow"];
/** how long access lasts: the choices the form offers (the server takes 1 to 24 hours); emergency access lasts 1 */
export const GUARD_ACCESS_HOURS = [1, 4, 24] as const;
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
  "guard.mode",
  "guard.operators",
  "guard.access",
] as const;

/** The kind of a request to leave Protect, as the server names it (a name kept from an earlier version of the API). */
export const GUARD_MODE_REQUEST = "level";

/** The mode given by name (any case) or by number; Observe, the default of a new installation, when it can't be read. */
export function guardModeOf(mode: GuardMode | number | string | undefined | null): GuardMode {
  if (typeof mode === "number") {
    if (mode < 0) return "Off";
    return mode > 0 ? "Protect" : "Observe";
  }
  return GUARD_MODES.find((m) => m.toLowerCase() === String(mode ?? "").toLowerCase()) ?? "Observe";
}

export interface GuardRule {
  id: string;
  title: string;
  description?: string;
  on: string;
  when?: string;
  severity?: string;
  /** what a match does in Protect; a missing value means the change needs access */
  protect?: GuardProtect | string;
  packId?: string;
  packVersion?: string;
}

export interface GuardRequest {
  id: string;
  number: string;
  /** "access" (temporary operators), GUARD_MODE_REQUEST (leaving Protect) */
  kind: string;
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
  /** the reason of an access request; the comment of other requests */
  comment?: string;
  /** approved access: it ends then; pending: the request expires then */
  expiresDate?: string;
  usedDate?: string;
  /** mode requests: the mode asked for */
  mode?: GuardMode | number;
  old?: Record<string, unknown>;
  /** access: users, hours, emergency */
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
  mode: GuardMode | number;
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
  afterTheFact: boolean;
  /** why it was let through: "trusted client", "access GR-0012", "emergency access GR-0013" */
  reason?: string;
}

/** Temporary operators: Backoffice users who may make every risky change in Protect until the time ends. */
export interface GuardAccess {
  id: string;
  number: string;
  users: string[];
  hours: number;
  state: GuardRequestState;
  emergency: boolean;
  requestedBy?: string;
  /** who gave or approved it; the operator themself for emergency access */
  givenBy?: string;
  givenDate?: string;
  until?: string;
  reason?: string;
}

export interface GuardStatus {
  mode: GuardMode | number;
  /** permanent operators, from the server configuration (SecurityPosture:Guard:Operators); read-only here. In Protect
   * they may make risky changes at any time. */
  operators: string[];
  trustedClients: string[];
  /** temporary operators now */
  activeAccess: GuardAccess[];
  rules: GuardRule[];
  pendingRequests: number;
  /** of the pending requests, those the signed-in user made (they can only wait or withdraw them) */
  pendingMine?: number;
  /** last 7 days by action name (Notify, RequireApproval, Block) */
  lastWeek: Partial<Record<GuardAction, number>>;
  /** leaving Protect, waiting for a second person */
  pendingModeRequest?: GuardRequest | null;
  /** guard events of the last 7 days per rule; rule ids may come in any case */
  lastWeekByRule?: { ruleId: string; count: number }[];
  /** outside Protect: changes of the last 7 days Protect would have stopped (made by people who aren't operators) */
  wouldStopLastWeek?: number;
  /** who made those changes, most first: the people to make temporary operators before turning Protect on;
   * canBeOperator: a Backoffice user (customers and unknown names can't be operators) */
  wouldStopBy?: { actor: string; count: number; canBeOperator?: boolean }[];
}

/** PUT guard/mode: raising applies at once; leaving Protect waits for a second person. Protect is refused (400 with a
 * message) while nobody but the caller could approve. */
export interface GuardModeChange {
  mode: GuardMode;
  comment?: string;
}

/** POST guard/access: makes Backoffice users temporary operators for a while. A security officer (manage or approve) does
 * it for other people at once; for yourself it waits for another person. Permanent operators can't be named. */
export interface GuardAccessGive {
  users: string[];
  hours: number;
  reason: string;
  /** a security officer makes themself alone a temporary operator for an hour, without a second person */
  emergency?: boolean;
}

/** The answer of the emergency stop. */
export interface GuardEmergencyResult {
  accessRevoked: number;
  requestsRejected: number;
  signedOut: number;
  /** minutes an access token already given out keeps working; 0 = sessions ended at once */
  accessTokensEndInMinutes?: number;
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

// Called after a request that changed something (approve, request a fix…), so the menu badges follow at once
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
      // a 400 with a message is a sentence the module wrote for people (e.g. "Name an approver first: …"): keep it whole too
      guarded = !!problem.requestNumber || (response.status === 400 && typeof problem.message === "string");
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

/** A Backoffice account as the platform's user search returns it (only the fields the Guard screen uses). */
export interface BackofficeUser {
  id: string;
  userName: string;
  email?: string;
}

/** Backoffice accounts by keyword (POST /api/platform/security/users/search), to pick temporary operators from; customers are left
 * out. Undefined when the list can't be read (no platform:security:query permission): the screen then asks for a typed
 * user name. */
async function backofficeUsers(keyword?: string, take = 50): Promise<BackofficeUser[] | undefined> {
  try {
    const response = await fetch("/api/platform/security/users/search", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ keyword: keyword?.trim() || undefined, skip: 0, take }),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (!response.ok) return undefined;
    const result = (await response.json()) as { results?: (BackofficeUser & { userType?: string })[]; users?: (BackofficeUser & { userType?: string })[] };
    return (result.results ?? result.users ?? []).filter((u) => !!u?.userName && String(u.userType ?? "").toLowerCase() !== "customer");
  } catch {
    return undefined;
  }
}

function withEnumKeys(assessment: Assessment): Assessment {
  return { ...assessment, scoreByCategory: pascalKeys(assessment.scoreByCategory) };
}

/** the scans to compare: none (the latest two), `to` alone, or `to` and `from`; `from` without `to` is ignored */
function compareQuery(from?: string, to?: string): string {
  if (!to) return "";
  const fromPart = from ? `&from=${encodeURIComponent(from)}` : "";
  return `?to=${encodeURIComponent(to)}` + fromPart;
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
      "/assessments/compare" + compareQuery(from, to),
    ),
  findings: (criteria: FindingSearch) => request<SearchResult<Finding>>("POST", "/findings/search", criteria),
  finding: (id: string) => request<FindingDetails>("GET", `/findings/${id}`),
  falsePositive: (id: string, comment?: string) => request<Finding>("POST", `/findings/${id}/false-positive`, { comment }),
  reopen: (id: string, comment?: string) => request<Finding>("POST", `/findings/${id}/reopen`, { comment }),
  fixPreview: (id: string) => request<ChangeRequest>("GET", `/findings/${id}/fix-preview`),
  proposeFix: (findingId: string, reason?: string) => request<ChangeRequest>("POST", "/changes", { findingId, reason }),
  changes: (states?: string[]) => request<SearchResult<ChangeRequest>>("POST", "/changes/search", { states, take: 50 }),
  approveChange: (id: string, comment?: string) => request<ChangeRequest>("POST", `/changes/${id}/approve`, { comment }),
  rejectChange: (id: string, comment?: string) => request<ChangeRequest>("POST", `/changes/${id}/reject`, { comment }),
  rollbackChange: (id: string) => request<ChangeRequest>("POST", `/changes/${id}/rollback`),
  requestRisk: (body: { findingId: string; alsoFindingIds?: string[]; reason: string; compensatingControl?: string; expiresDate: string }) => request<RiskAcceptance>("POST", "/risk-acceptances", body),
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
  sendTestEmail: () => request<{ sent: number }>("POST", "/notifications/test"),
  testRule: (cel: string, asset?: string) => request<{ valid: boolean; error?: string; results: { asset: string; outcome: string }[] }>("POST", "/rules/test", { cel, asset }),
  advisories: () => request<Advisory[]>("GET", "/advisories"),
  evidence: () => request<EvidencePack[]>("GET", "/evidence"),
  createEvidence: (framework: string, from?: string, to?: string) => request<EvidencePack>("POST", "/evidence", { framework, from, to }),
  evidenceUrl: (id: string, format: string) => `${BASE}/evidence/${id}/export?format=${format}`,
  emulator: () => request<EmulatorState>("GET", "/emulator"),
  activateScenario: (id: string) => request<Assessment>("POST", `/emulator/scenarios/${id}/activate`),
  deactivateScenario: () => request<void>("POST", "/emulator/deactivate"),
  uxEvents: (events: unknown[]) => request<void>("POST", "/ux/events", events),
  uxMetrics: () => request<TaskMetric[]>("GET", "/ux/metrics"),
  resetUx: (iteration?: string) => request<void>("DELETE", "/ux/events" + query("iteration", iteration)),
  guardStatus: async () => withGuardKeys(await request<GuardStatus>("GET", "/guard/status")),
  /** raising applies at once; leaving Protect returns the status with pendingModeRequest set (waits for another person) */
  setGuardMode: async (change: GuardModeChange) => withGuardKeys(await request<GuardStatus>("PUT", "/guard/mode", change)),
  /** the access request: Approved when it runs now, Pending when it waits for another person */
  giveGuardAccess: (access: GuardAccessGive) => request<GuardRequest>("POST", "/guard/access", access),
  revokeGuardAccess: (id: string, comment?: string) => request<GuardRequest>("POST", `/guard/access/${id}/revoke`, { comment }),
  /** revokes all access, rejects access requests and signs out every backoffice user but the caller */
  guardEmergencyStop: (comment?: string) => request<GuardEmergencyResult>("POST", "/guard/emergency", { comment }),
  guardEvents: (criteria: GuardEventSearch) => request<SearchResult<GuardEvent>>("POST", "/guard/events/search", criteria),
  /** what the module remembers about the signed-in person, in their user profile */
  me: () => request<{ tourTaken: boolean }>("GET", "/me"),
  setTourTaken: () => request<void>("PUT", "/me/tour"),
  guardEvent: (id: string) => request<GuardEvent>("GET", `/guard/events/${id}`),
  guardRequests: (criteria: GuardRequestSearch = {}) => request<SearchResult<GuardRequest>>("POST", "/guard/requests/search", { take: 50, ...criteria }),
  guardRequest: (id: string) => request<GuardRequest>("GET", `/guard/requests/${id}`),
  approveGuardRequest: (id: string, comment?: string) => request<GuardRequest>("POST", `/guard/requests/${id}/approve`, { comment }),
  rejectGuardRequest: (id: string, comment?: string) => request<GuardRequest>("POST", `/guard/requests/${id}/reject`, { comment }),
  /** the requester takes back their own pending request; it becomes Revoked */
  withdrawGuardRequest: (id: string, comment?: string) => request<GuardRequest>("POST", `/guard/requests/${id}/withdraw`, { comment }),
  /** Backoffice accounts to pick temporary operators from; undefined when the list can't be read */
  backofficeUsers,
};
