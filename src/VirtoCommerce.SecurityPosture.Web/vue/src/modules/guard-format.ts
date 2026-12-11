// Labels and colors of Security Guard modes, actions, operations and access groups, shared by the Guard, Approvals and
// Overview screens.
import { GUARD_ACCESS_GROUPS, GUARD_MODE_REQUEST, guardModeOf, type GuardAccessGroup, type GuardAction, type GuardEvent, type GuardMode, type GuardRequest, type GuardRule } from "./api";
import { t } from "./i18n";

type StatusVariant = "info" | "warning" | "danger" | "success" | "light-danger" | "info-dark" | "primary";

export const MODE_ICONS: Record<GuardMode, string> = {
  Off: "lucide-power-off",
  Observe: "lucide-eye",
  Protect: "lucide-shield-check",
};

const MODE_KEYS: Record<GuardMode, { name: string; text: string }> = {
  Off: { name: "SECURITY_POSTURE.GUARD.MODE_OFF_NAME", text: "SECURITY_POSTURE.GUARD.MODE_OFF_TEXT" },
  Observe: { name: "SECURITY_POSTURE.GUARD.MODE_OBSERVE_NAME", text: "SECURITY_POSTURE.GUARD.MODE_OBSERVE_TEXT" },
  Protect: { name: "SECURITY_POSTURE.GUARD.MODE_PROTECT_NAME", text: "SECURITY_POSTURE.GUARD.MODE_PROTECT_TEXT" },
};

export const modeName = (mode: GuardMode | number | string | undefined | null) => t(MODE_KEYS[guardModeOf(mode)].name);
export const modeText = (mode: GuardMode | number | string | undefined | null) => t(MODE_KEYS[guardModeOf(mode)].text);

/** Rule ids as people read them; the platform may camel-case them in dictionaries ("vC-GUARD-002"). */
export const ruleKey = (id: string | undefined) => (id ?? "").toUpperCase();

/** What a rule does in Protect: "Access" (the change needs access, the default) or "Notify" (only recorded). */
export const ruleNeedsAccess = (rule: Pick<GuardRule, "protect">) => String(rule.protect ?? "Access").toLowerCase() !== "notify";

// ---- Access groups -----------------------------------------------------------------------------------------------

const GROUP_KEYS: Record<GuardAccessGroup, string> = {
  all: "SECURITY_POSTURE.GUARD.GROUP_ALL",
  users: "SECURITY_POSTURE.GUARD.GROUP_USERS",
  keys: "SECURITY_POSTURE.GUARD.GROUP_KEYS",
  modules: "SECURITY_POSTURE.GUARD.GROUP_MODULES",
  settings: "SECURITY_POSTURE.GUARD.GROUP_SETTINGS",
  impersonation: "SECURITY_POSTURE.GUARD.GROUP_IMPERSONATION",
};

const GROUP_HINT_KEYS: Record<GuardAccessGroup, string> = {
  all: "SECURITY_POSTURE.GUARD.GROUP_ALL_HINT",
  users: "SECURITY_POSTURE.GUARD.GROUP_USERS_HINT",
  keys: "SECURITY_POSTURE.GUARD.GROUP_KEYS_HINT",
  modules: "SECURITY_POSTURE.GUARD.GROUP_MODULES_HINT",
  settings: "SECURITY_POSTURE.GUARD.GROUP_SETTINGS_HINT",
  impersonation: "SECURITY_POSTURE.GUARD.GROUP_IMPERSONATION_HINT",
};

const groupOfName = (group: string) => (["all", ...GUARD_ACCESS_GROUPS] as GuardAccessGroup[]).find((g) => g === group.toLowerCase());

/** "Users and roles", "API keys and apps"; an unknown group as it is. */
export function groupLabel(group: string): string {
  const known = groupOfName(group);
  return known ? t(GROUP_KEYS[known]) : group;
}

export function groupHint(group: GuardAccessGroup): string {
  return t(GROUP_HINT_KEYS[group]);
}

/** The groups of an access in words: "Everything", or "Users and roles, Modules". */
export function groupsLabel(groups: string[] | undefined): string {
  const list = groups ?? [];
  if (list.some((g) => g.toLowerCase() === "all")) return groupLabel("all");
  return list.map(groupLabel).join(", ") || "—";
}

/** The access group an operation belongs to; undefined for operations access does not cover (sign-in). */
export function groupOf(operation: string | undefined): GuardAccessGroup | undefined {
  switch (operation) {
    case "user.changing":
    case "user.password":
    case "role.changing":
      return "users";
    case "apikey.saving":
    case "oauthapp.saving":
      return "keys";
    case "module.changing":
      return "modules";
    case "setting.saving":
      return "settings";
    case "user.impersonating":
      return "impersonation";
    default:
      return undefined;
  }
}

// ---- Actions and events ------------------------------------------------------------------------------------------

const ACTION_KEYS: Record<GuardAction, string> = {
  Block: "SECURITY_POSTURE.GUARD.ACTION_BLOCK",
  RequireApproval: "SECURITY_POSTURE.GUARD.ACTION_APPROVAL",
  Notify: "SECURITY_POSTURE.GUARD.ACTION_NOTIFY",
  Allow: "SECURITY_POSTURE.GUARD.ACTION_ALLOW",
};

/** An event's badge: "Blocked", "Waiting for access", "Recorded", "Allowed: access GR-0012". */
export function eventLabel(event: Pick<GuardEvent, "action" | "reason">): string {
  if (event.action === "Allow" && event.reason) return t("SECURITY_POSTURE.GUARD.ACTION_ALLOW_REASON", { reason: reasonLabel(event.reason) });
  return t(ACTION_KEYS[event.action] ?? ACTION_KEYS.Notify);
}

/** Why the guard let an operation through, in words: "trusted client", "access GR-0012", "emergency access GR-0013". */
export function reasonLabel(reason: string): string {
  const lower = reason.trim().toLowerCase();
  if (lower === "trusted client") return t("SECURITY_POSTURE.GUARD.REASON_TRUSTED_CLIENT");
  const access = /^(emergency\s+)?access\s+(\S+)$/i.exec(reason.trim());
  if (access) {
    return access[1] ? t("SECURITY_POSTURE.GUARD.REASON_EMERGENCY_ACCESS", { number: access[2] }) : t("SECURITY_POSTURE.GUARD.REASON_ACCESS", { number: access[2] });
  }
  return reason;
}

export function actionVariant(action: GuardAction): StatusVariant {
  switch (action) {
    case "Block":
      return "danger";
    case "RequireApproval":
      return "warning";
    case "Allow":
      return "success";
    default:
      return "info";
  }
}

const OPERATION_KEYS: Record<string, string> = {
  "user.changing": "SECURITY_POSTURE.GUARD.OP_USER_CHANGING",
  "user.password": "SECURITY_POSTURE.GUARD.OP_USER_PASSWORD",
  "role.changing": "SECURITY_POSTURE.GUARD.OP_ROLE_CHANGING",
  "apikey.saving": "SECURITY_POSTURE.GUARD.OP_APIKEY_SAVING",
  "oauthapp.saving": "SECURITY_POSTURE.GUARD.OP_OAUTHAPP_SAVING",
  "module.changing": "SECURITY_POSTURE.GUARD.OP_MODULE_CHANGING",
  "setting.saving": "SECURITY_POSTURE.GUARD.OP_SETTING_SAVING",
  "user.impersonating": "SECURITY_POSTURE.GUARD.OP_USER_IMPERSONATING",
  "user.signin": "SECURITY_POSTURE.GUARD.OP_USER_SIGNIN",
  "guard.mode": "SECURITY_POSTURE.GUARD.OP_GUARD_MODE",
  "guard.operators": "SECURITY_POSTURE.GUARD.OP_GUARD_OPERATORS",
  "guard.access": "SECURITY_POSTURE.GUARD.OP_GUARD_ACCESS",
};

export function operationLabel(operation?: string): string {
  if (!operation) return "—";
  return OPERATION_KEYS[operation] ? t(OPERATION_KEYS[operation]) : operation;
}

// ---- Requests ----------------------------------------------------------------------------------------------------

const strings = (value: unknown): string[] => (Array.isArray(value) ? value.map(String) : typeof value === "string" && value ? value.split(",").map((x) => x.trim()) : []);

/** A value of a request's `new` map by key in any case (the platform may camel-case dictionary keys). */
export function requestValue(request: GuardRequest, key: string): unknown {
  const map = request.new ?? {};
  const found = Object.keys(map).find((k) => k.toLowerCase() === key.toLowerCase());
  return found === undefined ? undefined : map[found];
}

/** What an access request is for: its operators, groups, hours and whether it is emergency access. */
export function accessOf(request: GuardRequest) {
  return {
    users: strings(requestValue(request, "users")),
    groups: strings(requestValue(request, "groups")),
    hours: Number(requestValue(request, "hours")) || undefined,
    emergency: requestValue(request, "emergency") === true || String(requestValue(request, "emergency")).toLowerCase() === "true",
  };
}

/** The operators an operators request adds. */
export const operatorsAdded = (request: GuardRequest) => strings(requestValue(request, "add"));

/** What a request asks for, in a sentence people read. */
export function requestSummary(request: GuardRequest): string {
  if (request.kind === GUARD_MODE_REQUEST) return t("SECURITY_POSTURE.GUARD.REQUEST_LEAVE_PROTECT", { mode: modeName(request.mode) });
  switch (request.kind) {
    case "operators":
      return t("SECURITY_POSTURE.GUARD.REQUEST_ADD_OPERATORS", { users: operatorsAdded(request).join(", ") || "—" });
    case "access": {
      const access = accessOf(request);
      const values = { users: access.users.join(", ") || request.requestedBy, groups: groupsLabel(access.groups), hours: access.hours ?? 1 };
      return access.emergency ? t("SECURITY_POSTURE.GUARD.REQUEST_EMERGENCY_ACCESS", values) : t("SECURITY_POSTURE.GUARD.REQUEST_ACCESS", values);
    }
    default:
      if (request.summary) return request.summary;
      return [operationLabel(request.operation), request.targetName ?? request.targetKey].filter(Boolean).join(": ");
  }
}

export function sameUser(a?: string, b?: string): boolean {
  return !!a && !!b && a.toLowerCase() === b.toLowerCase();
}
