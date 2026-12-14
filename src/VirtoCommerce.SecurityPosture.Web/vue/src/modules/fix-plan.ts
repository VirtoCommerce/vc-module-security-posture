// The fix plan of a vulnerable package (control VC-SC-001): the server puts it in the finding's evidence. The component is
// what brought the package (the platform, a module or the .NET runtime); a Virto advisory (VCSA) names the release that
// fixes it on the installation's own release line.
import type { Finding } from "./api";
import { copyText } from "./format";
import { t } from "./i18n";

export const VULN_CONTROL = "VC-SC-001";
export const VIRTO_HELP_URL = "https://help.virtocommerce.com/";
export const ADVISORY_REPOSITORY = "https://github.com/VirtoCommerce/vc-security-advisories";

export type FixStatus = "available" | "waiting" | "author" | "hosting";
export type FixOwner = "virto" | "partner" | "hosting";

export interface FixPlan {
  component: string;
  componentVersion?: string;
  owner: FixOwner;
  status: FixStatus;
  version?: string;
  advisory?: string;
  /** an advisory of the same package without a fixed release yet: the update fixes the others only */
  openAdvisory?: string;
  /** what the Virto advisory says could happen, and its details; only when one advisory governs the fix */
  summary?: string;
  details?: string;
}

const text = (v: unknown) => (typeof v === "string" && v ? v : undefined);

export function fixPlanOf(f: Pick<Finding, "controlId" | "evidence">): FixPlan | undefined {
  if (f.controlId !== VULN_CONTROL) return undefined;
  const e = f.evidence ?? {};
  const status = text(e["fix.status"]) as FixStatus | undefined;
  if (!status) return undefined;
  return {
    component: text(e.component) ?? "platform",
    componentVersion: text(e.componentVersion),
    owner: (text(e.owner) as FixOwner) ?? "virto",
    status,
    version: text(e["fix.version"]),
    advisory: text(e["fix.advisory"]),
    openAdvisory: text(e["fix.openAdvisory"]),
    summary: text(e["fix.summary"]),
    details: text(e["fix.details"]),
  };
}

const COMPONENT_KEYS = new Map([
  ["platform", "SECURITY_POSTURE.FIX_PLAN.PLATFORM"],
  ["runtime", "SECURITY_POSTURE.FIX_PLAN.RUNTIME"],
]);

export const componentName = (component: string) => {
  const key = COMPONENT_KEYS.get(component);
  return key ? t(key) : component;
};

/** who does what: Virto releases the fix (or is preparing it), and the customer's developer or SI installs it */
export function ownerName(owner: FixOwner, status?: FixStatus) {
  if (owner === "virto") {
    return t(status === "available" ? "SECURITY_POSTURE.FIX_PLAN.OWNER_VIRTO" : "SECURITY_POSTURE.FIX_PLAN.OWNER_VIRTO_WAITING");
  }
  return t(owner === "hosting" ? "SECURITY_POSTURE.FIX_PLAN.OWNER_HOSTING" : "SECURITY_POSTURE.FIX_PLAN.OWNER_PARTNER");
}

export const isVirtoAdvisory = (id?: string) => !!id && id.toUpperCase().startsWith("VCSA-");

export const advisoryUrl = (id: string) => `${ADVISORY_REPOSITORY}/blob/main/advisories/osv/${encodeURIComponent(id)}.json`;

/** what a support request needs, as plain text; nothing is sent anywhere */
export function supportDetails(f: Pick<Finding, "title" | "evidence" | "advisoryIds" | "controlId">): string {
  const e = f.evidence ?? {};
  const plan = fixPlanOf(f);
  const fixedIn = text(e.fixedIn) ? " (fixed in " + text(e.fixedIn) + ")" : "";
  const lines = [
    `Security Posture finding: ${f.title}`,
    `Package: ${text(e.package) ?? "?"} ${text(e.installedVersion) ?? ""}${fixedIn}`.trim(),
    `Advisories: ${(f.advisoryIds ?? []).map((id) => id.split("|")[0]).join(", ")}`,
  ];
  if (plan) lines.push(`Component: ${plan.component} ${plan.componentVersion ?? ""}`.trim());
  if (text(e.foundIn)) lines.push(`Found in: ${text(e.foundIn)}`);
  return lines.join("\n");
}

export const copySupportDetails = (f: Parameters<typeof supportDetails>[0]) => copyText(supportDetails(f));

/** copies the details, then opens Virto Commerce's help center in a new tab */
export async function contactVirto(f: Parameters<typeof supportDetails>[0]): Promise<boolean> {
  const copied = await copySupportDetails(f);
  window.open(VIRTO_HELP_URL, "_blank", "noopener");
  return copied;
}
