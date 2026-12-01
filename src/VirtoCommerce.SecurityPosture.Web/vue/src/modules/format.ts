import type { FindingState, Severity } from "./api";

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

export const CATEGORY_LABELS: Record<string, string> = {
  IdentityAccess: "Identity & access",
  SessionsTokens: "Sessions & tokens",
  ApiIntegrations: "API & integrations",
  AiAgents: "AI agents",
  DataProtection: "Data protection",
  ApplicationHardening: "Application hardening",
  ModulesSupplyChain: "Modules & supply chain",
  MonitoringAudit: "Monitoring & audit",
  StorefrontXapi: "Storefront & xAPI",
  Hosting: "Hosting",
};

export const STATE_LABELS: Record<string, string> = {
  Open: "Open",
  InProgress: "In progress",
  FixProposed: "Fix requested",
  Fixed: "Fixed, verifying",
  Resolved: "Resolved",
  RiskAccepted: "Risk accepted",
  FalsePositive: "False positive",
  Regressed: "Regressed",
  PendingApproval: "Waiting for approval",
  Pending: "Waiting for approval",
  Approved: "Approved",
  Applied: "Applied",
  Verified: "Verified",
  Failed: "Failed",
  Rejected: "Rejected",
  RolledBack: "Rolled back",
  Expired: "Expired",
  Revoked: "Revoked",
  Staged: "Waiting for review",
  Active: "Active",
  Superseded: "Superseded",
  Dismissed: "Dismissed",
};

export const ASK_AGENT_PROMPTS = [
  "Brief me on this week's security posture",
  "Triage my critical findings and propose owners",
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
  return new Date(date).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
}

export function formatDateTime(date?: string): string {
  if (!date) return "—";
  return new Date(date).toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
}

export function relative(date?: string): string {
  if (!date) return "—";
  const minutes = Math.round((Date.now() - new Date(date).getTime()) / 60_000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours} h ago`;
  return `${Math.round(hours / 24)} d ago`;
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
  if (typeof value === "boolean") return value ? "yes" : "no";
  if (Array.isArray(value)) return value.length ? value.join(", ") : "none";
  return String(value);
}
