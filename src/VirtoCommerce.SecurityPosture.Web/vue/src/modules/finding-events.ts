// What happened to a finding, in words, and the tone of each event: shared by the finding card and its history grid.
import type { FindingEvent } from "./api";
import { t } from "./i18n";

const EVENT_LABELS: Record<string, string> = {
  Opened: "SECURITY_POSTURE.FINDING.EVENT_OPENED",
  Regressed: "SECURITY_POSTURE.FINDING.EVENT_REGRESSED",
  Resolved: "SECURITY_POSTURE.FINDING.EVENT_RESOLVED",
  Assigned: "SECURITY_POSTURE.FINDING.EVENT_ASSIGNED",
  FixProposed: "SECURITY_POSTURE.FINDING.EVENT_FIX_PROPOSED",
  FixApplied: "SECURITY_POSTURE.FINDING.EVENT_FIX_APPLIED",
  FixFailed: "SECURITY_POSTURE.FINDING.EVENT_FIX_FAILED",
  FixRejected: "SECURITY_POSTURE.FINDING.EVENT_FIX_REJECTED",
  FixRolledBack: "SECURITY_POSTURE.FINDING.EVENT_FIX_ROLLED_BACK",
  VerifyFailed: "SECURITY_POSTURE.FINDING.EVENT_VERIFY_FAILED",
  RiskAcceptanceRequested: "SECURITY_POSTURE.FINDING.EVENT_RISK_ACCEPTANCE_REQUESTED",
  RiskAccepted: "SECURITY_POSTURE.FINDING.EVENT_RISK_ACCEPTED",
  RiskAcceptanceRejected: "SECURITY_POSTURE.FINDING.EVENT_RISK_ACCEPTANCE_REJECTED",
  MarkedFalsePositive: "SECURITY_POSTURE.FINDING.EVENT_MARKED_FALSE_POSITIVE",
  Reopened: "SECURITY_POSTURE.FINDING.EVENT_REOPENED",
  FalsePositiveExpired: "SECURITY_POSTURE.FINDING.EVENT_FALSE_POSITIVE_EXPIRED",
  Imported: "SECURITY_POSTURE.FINDING.EVENT_IMPORTED",
};

export const eventLabel = (type: string) => (EVENT_LABELS[type] ? t(EVENT_LABELS[type]) : type);

export type EventTone = "bad" | "good" | "agent" | "system" | "";

export function eventTone(e: FindingEvent): EventTone {
  if (e.type === "Regressed" || e.type === "Opened" || e.type === "FixFailed" || e.type === "FalsePositiveExpired") return "bad";
  if (e.type === "Resolved" || e.type === "FixApplied" || e.type === "RiskAccepted") return "good";
  if (e.actorType === "Agent") return "agent";
  if (e.actorType === "System") return "system";
  return "";
}
