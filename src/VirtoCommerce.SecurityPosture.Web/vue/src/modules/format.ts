import type { FindingState, Severity } from "./api";
import { locale, t } from "./i18n";

export const CATEGORIES = [
  "IdentityAccess",
  "SessionsTokens",
  "ApiIntegrations",
  "AiAgents",
  "DataProtection",
  "ApplicationHardening",
  "ModulesSupplyChain",
  "MonitoringAudit",
  "StorefrontXapi",
  "Hosting",
] as const;

export const CATEGORY_ICONS: Record<string, string> = {
  IdentityAccess: "lucide-user-check",
  SessionsTokens: "lucide-timer",
  ApiIntegrations: "lucide-plug",
  AiAgents: "lucide-bot",
  DataProtection: "lucide-lock",
  ApplicationHardening: "lucide-shield",
  ModulesSupplyChain: "lucide-package",
  MonitoringAudit: "lucide-scroll-text",
  StorefrontXapi: "lucide-store",
  Hosting: "lucide-server",
};

/** A key → label map whose labels are translated when read, so `LABELS[x] ?? x` follows the UI language. */
function translatedLabels(keys: Record<string, string>): Record<string, string> {
  return new Proxy(keys, {
    get: (target, prop) => (typeof prop === "string" && Object.prototype.hasOwnProperty.call(target, prop) ? t(target[prop]) : undefined),
  });
}

export const CATEGORY_LABELS: Record<string, string> = translatedLabels({
  IdentityAccess: "SECURITY_POSTURE.FORMAT.CATEGORY_IDENTITY_ACCESS",
  SessionsTokens: "SECURITY_POSTURE.FORMAT.CATEGORY_SESSIONS_TOKENS",
  ApiIntegrations: "SECURITY_POSTURE.FORMAT.CATEGORY_API_INTEGRATIONS",
  AiAgents: "SECURITY_POSTURE.FORMAT.CATEGORY_AI_AGENTS",
  DataProtection: "SECURITY_POSTURE.FORMAT.CATEGORY_DATA_PROTECTION",
  ApplicationHardening: "SECURITY_POSTURE.FORMAT.CATEGORY_APPLICATION_HARDENING",
  ModulesSupplyChain: "SECURITY_POSTURE.FORMAT.CATEGORY_MODULES_SUPPLY_CHAIN",
  MonitoringAudit: "SECURITY_POSTURE.FORMAT.CATEGORY_MONITORING_AUDIT",
  StorefrontXapi: "SECURITY_POSTURE.FORMAT.CATEGORY_STOREFRONT_XAPI",
  Hosting: "SECURITY_POSTURE.FORMAT.CATEGORY_HOSTING",
});

export const STATE_LABELS: Record<string, string> = translatedLabels({
  Open: "SECURITY_POSTURE.FORMAT.STATE_OPEN",
  InProgress: "SECURITY_POSTURE.FORMAT.STATE_IN_PROGRESS",
  FixProposed: "SECURITY_POSTURE.FORMAT.STATE_FIX_PROPOSED",
  Fixed: "SECURITY_POSTURE.FORMAT.STATE_FIXED",
  Resolved: "SECURITY_POSTURE.FORMAT.STATE_RESOLVED",
  RiskAccepted: "SECURITY_POSTURE.FORMAT.STATE_RISK_ACCEPTED",
  FalsePositive: "SECURITY_POSTURE.FORMAT.STATE_FALSE_POSITIVE",
  Regressed: "SECURITY_POSTURE.FORMAT.STATE_REGRESSED",
  PendingApproval: "SECURITY_POSTURE.FORMAT.STATE_PENDING_APPROVAL",
  Pending: "SECURITY_POSTURE.FORMAT.STATE_PENDING",
  Approved: "SECURITY_POSTURE.FORMAT.STATE_APPROVED",
  Applied: "SECURITY_POSTURE.FORMAT.STATE_APPLIED",
  Verified: "SECURITY_POSTURE.FORMAT.STATE_VERIFIED",
  Failed: "SECURITY_POSTURE.FORMAT.STATE_FAILED",
  Rejected: "SECURITY_POSTURE.FORMAT.STATE_REJECTED",
  RolledBack: "SECURITY_POSTURE.FORMAT.STATE_ROLLED_BACK",
  Expired: "SECURITY_POSTURE.FORMAT.STATE_EXPIRED",
  Revoked: "SECURITY_POSTURE.FORMAT.STATE_REVOKED",
  Staged: "SECURITY_POSTURE.FORMAT.STATE_STAGED",
  Active: "SECURITY_POSTURE.FORMAT.STATE_ACTIVE",
  Superseded: "SECURITY_POSTURE.FORMAT.STATE_SUPERSEDED",
  Dismissed: "SECURITY_POSTURE.FORMAT.STATE_DISMISSED",
});

// Prompts copied into an AI agent; the chip shows the prompt itself, so they stay in English like the agent's tools.
export const ASK_AGENT_PROMPTS = [
  "Brief me on this week's security posture",
  "Triage my critical findings and say what to fix first",
  "Why did a control regress, and when?",
  "Prepare me for the PCI DSS audit",
];

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

type StatusVariant = "info" | "warning" | "danger" | "success" | "light-danger" | "info-dark" | "primary";

export function severityVariant(severity: Severity): StatusVariant {
  switch (severity) {
    case "Critical":
      return "danger";
    case "High":
      return "light-danger";
    case "Medium":
      return "warning";
    default:
      return "info";
  }
}

export function stateVariant(state: FindingState | string): StatusVariant {
  switch (state) {
    case "Regressed":
      return "danger";
    case "Open":
      return "warning";
    case "InProgress":
    case "FixProposed":
    case "Fixed":
      return "info";
    case "Resolved":
      return "success";
    case "RiskAccepted":
      return "primary";
    default:
      return "info-dark";
  }
}

export function changeVariant(state: string): StatusVariant {
  switch (state) {
    case "PendingApproval":
    case "Pending":
      return "warning";
    case "Verified":
    case "Applied":
    case "Approved":
      return "success";
    case "Failed":
    case "Rejected":
      return "danger";
    default:
      return "info-dark";
  }
}

export function scoreTone(score: number, target: number): "good" | "warn" | "bad" {
  if (score >= target) return "good";
  if (score >= target - 20) return "warn";
  return "bad";
}

export function daysUntil(date?: string): number | undefined {
  if (!date) return undefined;
  return Math.round((new Date(date).getTime() - Date.now()) / 86_400_000);
}

export function formatDate(date?: string): string {
  if (!date) return "—";
  return new Date(date).toLocaleDateString(locale(), { day: "numeric", month: "short", year: "numeric" });
}

export function formatDateTime(date?: string): string {
  if (!date) return "—";
  return new Date(date).toLocaleString(locale(), { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
}

export function relative(date?: string): string {
  if (!date) return "—";
  const minutes = Math.round((Date.now() - new Date(date).getTime()) / 60_000);
  if (minutes < 1) return t("SECURITY_POSTURE.FORMAT.JUST_NOW");
  if (minutes < 60) return t("SECURITY_POSTURE.FORMAT.MINUTES_AGO", { count: minutes });
  const hours = Math.round(minutes / 60);
  if (hours < 24) return t("SECURITY_POSTURE.FORMAT.HOURS_AGO", { count: hours });
  return t("SECURITY_POSTURE.FORMAT.DAYS_AGO", { count: Math.round(hours / 24) });
}

export function evidenceLabel(key: string): string {
  return key
    .replace(/^item\./, "")
    .split(".")
    .map((part) => part.replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase())
    .join(" › ");
}

export function evidenceValue(value: unknown): string {
  if (value === null || value === undefined) return "—";
  if (typeof value === "boolean") return value ? t("SECURITY_POSTURE.FORMAT.YES") : t("SECURITY_POSTURE.FORMAT.NO");
  if (Array.isArray(value)) return value.length ? value.join(", ") : t("SECURITY_POSTURE.FORMAT.NONE");
  return String(value);
}
