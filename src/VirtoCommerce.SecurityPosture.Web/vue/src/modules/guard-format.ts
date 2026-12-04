// Labels and colors of Security Guard levels, actions and operations, shared by the Guard, Approvals and Overview screens.
import { GUARD_LEVELS, type GuardAction, type GuardEvent, type GuardLevel, type GuardRequest, type GuardRule } from "./api";
import { t } from "./i18n";

type StatusVariant = "info" | "warning" | "danger" | "success" | "light-danger" | "info-dark" | "primary";

export const LEVEL_ICONS = ["lucide-eye", "lucide-shield-check", "lucide-shield-half", "lucide-lock"];

export const levelName = (index: number) => t(`SECURITY_POSTURE.GUARD.LEVEL_${index}_NAME`);
export const levelText = (index: number) => t(`SECURITY_POSTURE.GUARD.LEVEL_${index}_TEXT`);
export const levelKey = (index: number): GuardLevel => GUARD_LEVELS[Math.max(0, Math.min(3, index))];

/** Modes the Guard screen offers: the four levels (0..3) and Custom (4: per-rule actions, otherwise as Guarded). */
export const CUSTOM_MODE = 4;
export const GUARD_MODES = [0, 1, 2, 3, CUSTOM_MODE];
export const MODE_ICONS = [...LEVEL_ICONS, "lucide-sliders-horizontal"];
export const modeName = (mode: number) => (mode === CUSTOM_MODE ? t("SECURITY_POSTURE.GUARD.CUSTOM_NAME") : levelName(mode));
export const modeText = (mode: number) => (mode === CUSTOM_MODE ? t("SECURITY_POSTURE.GUARD.CUSTOM_TEXT") : levelText(mode));

/** The actions a person can choose for a rule in custom mode (the server doesn't accept Allow). */
export const CUSTOM_ACTIONS: GuardAction[] = ["Notify", "RequireApproval", "Block"];

/** How strict an action is, as the server compares them: a lower number lets more through. */
export function actionStrength(action: GuardAction | undefined): number {
  switch (action) {
    case "Block":
      return 3;
    case "RequireApproval":
      return 2;
    case "Notify":
      return 1;
    default:
      return 0;
  }
}

/** Rule ids as people read them; the platform may camel-case them in dictionaries ("vC-GUARD-002"). */
export const ruleKey = (id: string | undefined) => (id ?? "").toUpperCase();

const ACTION_KEYS: Record<GuardAction, string> = {
  Block: "SECURITY_POSTURE.GUARD.ACTION_BLOCK",
  RequireApproval: "SECURITY_POSTURE.GUARD.ACTION_APPROVAL",
  Notify: "SECURITY_POSTURE.GUARD.ACTION_NOTIFY",
  Allow: "SECURITY_POSTURE.GUARD.ACTION_ALLOW",
};

/** A rule's action, as the matrix shows it: "Block", "Approval", "Record", "Allow". */
export function actionShort(action: GuardAction): string {
  return t(`${ACTION_KEYS[action] ?? ACTION_KEYS.Notify}_SHORT`);
}

/** The short word for an action given by name in any case ("notify", "RequireApproval"); other text as it is. */
export function actionLabel(value: unknown): string {
  const name = String(value ?? "");
  const action = (Object.keys(ACTION_KEYS) as GuardAction[]).find((a) => a.toLowerCase() === name.toLowerCase());
  return action ? actionShort(action) : name;
}

/** An event's badge: "Blocked", "Waiting for approval", "Recorded", "Allowed: break-glass". */
export function eventLabel(event: Pick<GuardEvent, "action" | "reason">): string {
  if (event.action === "Allow" && event.reason) return t("SECURITY_POSTURE.GUARD.ACTION_ALLOW_REASON", { reason: reasonLabel(event.reason) });
  return t(ACTION_KEYS[event.action] ?? ACTION_KEYS.Notify);
}

export function reasonLabel(reason: string): string {
  switch (reason.toLowerCase()) {
    case "break-glass":
      return t("SECURITY_POSTURE.GUARD.REASON_BREAK_GLASS");
    case "trusted client":
      return t("SECURITY_POSTURE.GUARD.REASON_TRUSTED_CLIENT");
    case "permit":
      return t("SECURITY_POSTURE.GUARD.REASON_PERMIT");
    default:
      return reason;
  }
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
};

export function operationLabel(operation?: string): string {
  if (!operation) return "—";
  return OPERATION_KEYS[operation] ? t(OPERATION_KEYS[operation]) : operation;
}

/** The rule's action at a level: a missing level falls back to the nearest lower one, then Notify. */
export function ruleAction(rule: GuardRule, level: number): GuardAction {
  for (let l = level; l >= 0; l--) {
    const action = rule.actions?.[String(l)];
    if (action) return action;
  }
  return "Notify";
}

/** What a request asks for, in a sentence; the server's summary when it has one. */
export function requestSummary(request: GuardRequest, levelOf: (value: GuardRequest["level"]) => number): string {
  if (request.kind === "custom") return customRequestSummary(request);
  if (request.summary) return request.summary;
  if (request.kind === "level" && request.level !== undefined) return t("SECURITY_POSTURE.GUARD.LOWER_TO", { level: levelName(levelOf(request.level)) });
  return [operationLabel(request.operation), request.targetName ?? request.targetKey].filter(Boolean).join(": ");
}

const CUSTOM_META_KEYS = ["custommode", "customactions"];

/** A custom-rules request: "Custom guard rules: 2 rules change" or "Turn the custom guard rules off". */
export function customRequestSummary(request: GuardRequest): string {
  const after = request.new ?? {};
  const modeKey = Object.keys(after).find((k) => k.toLowerCase() === "custommode");
  if (modeKey && after[modeKey] === false) return t("SECURITY_POSTURE.GUARD.CUSTOM_REQUEST_OFF");
  const count = Object.keys(after).filter((k) => !CUSTOM_META_KEYS.includes(k.toLowerCase())).length;
  return count ? t("SECURITY_POSTURE.GUARD.CUSTOM_REQUEST_SUMMARY", { count }, count) : t("SECURITY_POSTURE.GUARD.CUSTOM_REQUEST_ON");
}

export function sameUser(a?: string, b?: string): boolean {
  return !!a && !!b && a.toLowerCase() === b.toLowerCase();
}
