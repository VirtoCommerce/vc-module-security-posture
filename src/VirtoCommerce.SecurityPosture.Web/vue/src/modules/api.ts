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
  packId: string;
  packVersion: string;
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
}

export interface PackDiff {
  added: string[];
  changed: string[];
  changeNotes?: string[];
  removed: string[];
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
    try {
      message = (JSON.parse(text) as { message?: string }).message ?? text;
    } catch {
      // not JSON
    }
    throw new Error(readableError(message) || `${response.status} ${response.statusText}`);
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
  compare: () => request<{ from?: Assessment; to: Assessment; newlyFailing: { controlId: string; assetName: string }[]; newlyPassing: { controlId: string; assetName: string }[]; scoreChange: number }>("GET", "/assessments/compare"),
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
};
