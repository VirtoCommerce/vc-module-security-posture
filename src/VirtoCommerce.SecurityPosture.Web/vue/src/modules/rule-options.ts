// Labels and options shared by the Rules blade and its Sources, Controls and Custom rule blades. Functions, not
// constants, so the labels follow a language switch when read in computed values and templates.
import type { RuleSource } from "./api";
import { CATEGORIES, CATEGORY_LABELS } from "./format";
import { t } from "./i18n";

export const sourceKinds = () => [
  { value: "GitHubRepository", label: t("SECURITY_POSTURE.RULES.KIND_GITHUB_REPOSITORY") },
  { value: "GitHubAdvisories", label: t("SECURITY_POSTURE.RULES.KIND_GITHUB_ADVISORIES") },
  { value: "Osv", label: t("SECURITY_POSTURE.RULES.KIND_OSV") },
  { value: "Kev", label: t("SECURITY_POSTURE.RULES.KIND_KEV") },
  { value: "Feed", label: t("SECURITY_POSTURE.RULES.KIND_FEED") },
  { value: "LocalFolder", label: t("SECURITY_POSTURE.RULES.KIND_LOCAL_FOLDER") },
  { value: "Builtin", label: t("SECURITY_POSTURE.RULES.KIND_BUILTIN") },
];

const SEVERITY_KEYS: Record<string, string> = {
  critical: "SECURITY_POSTURE.RULES.SEVERITY_CRITICAL",
  high: "SECURITY_POSTURE.RULES.SEVERITY_HIGH",
  medium: "SECURITY_POSTURE.RULES.SEVERITY_MEDIUM",
  low: "SECURITY_POSTURE.RULES.SEVERITY_LOW",
};
export const SEVERITIES = ["critical", "high", "medium", "low"];

/** A control's severity in the UI language; an unknown value is shown as it is. */
export const severityLabel = (severity: string) => {
  const key = SEVERITY_KEYS[severity?.toLowerCase()];
  return key ? t(key) : severity;
};

const SEVERITY_VARIANTS: Record<string, "danger" | "warning" | "info"> = { critical: "danger", high: "danger", medium: "warning", low: "info" };

/** VcStatus variant of a severity: critical and high are danger, medium warning, low (and unknown) info. */
export const severityVariant = (severity: string) => SEVERITY_VARIANTS[severity?.toLowerCase()] ?? "info";

const FIX_KEYS: Record<string, string> = {
  automatic: "SECURITY_POSTURE.FINDING.FIX_AUTOMATIC",
  guided: "SECURITY_POSTURE.FINDING.FIX_GUIDED",
  hosting: "SECURITY_POSTURE.FINDING.FIX_HOSTING",
};

/** How a control's finding is fixed, in the UI language; an unknown kind is shown as it is. */
export const fixLabel = (kind?: string) => {
  const key = FIX_KEYS[kind?.toLowerCase() ?? ""];
  return key ? t(key) : (kind ?? "");
};

export const severityOptions = () => SEVERITIES.map((s) => ({ value: s, label: severityLabel(s) }));

export const categoryOptions = () => CATEGORIES.map((c) => ({ value: c as string, label: CATEGORY_LABELS[c as string] ?? c }));

/** A failed check counts only for an enabled source that was checked; the custom rules source has nothing to fetch. */
export const sourceFailed = (s: RuleSource) => s.enabled && s.id !== "custom" && !(s.id === PRIVATE_FEED && !s.hasToken) && s.kind !== "Builtin" && s.lastCheckSucceeded === false && !!s.lastCheckedDate;

/** Virto's private feed of security advisories: read with the customer's SAS token. */
export const PRIVATE_FEED = "virto-private";
/** Virto's public feed: its address and trusted key come from the server configuration only */
export const PUBLIC_FEED = "virto-public";

// A source that was never checked isn't a failed one.
export function sourceStatus(s: RuleSource): { label: string; variant: "info-dark" | "danger" | "success" | "info" | "warning" } {
  if (s.id === PRIVATE_FEED && !s.hasToken) return { label: t("SECURITY_POSTURE.RULES.STATUS_NEEDS_TOKEN"), variant: "warning" };
  if (!s.enabled) return { label: t("SECURITY_POSTURE.RULES.STATUS_OFF"), variant: "info-dark" };
  if (s.id === "custom" || s.kind === "Builtin") return { label: t("SECURITY_POSTURE.RULES.STATUS_READY"), variant: "success" };
  if (!s.lastCheckedDate) return { label: t("SECURITY_POSTURE.RULES.STATUS_NOT_CHECKED"), variant: "info" };
  return s.lastCheckSucceeded
    ? { label: t("SECURITY_POSTURE.RULES.STATUS_OK"), variant: "success" }
    : { label: t("SECURITY_POSTURE.RULES.STATUS_CHECK_FAILED"), variant: "danger" };
}
