// Findings as a PDF to share with the team: a print-ready A4 report in a hidden frame, printed with the browser's own
// dialog ("Save as PDF"). No PDF library: every language prints as the screen shows it, and the module ships no extra code.
import { api, type Control, type Finding, type FindingSearch, type Severity } from "./api";
import { CATEGORY_LABELS, daysUntil, formatDate, STATE_LABELS } from "./format";
import { locale, t } from "./i18n";
import { loadPreviewFeatures, previewFeatures } from "./preview";

const MAX_FINDINGS = 1000;
const SEVERITY_ORDER: Severity[] = ["Critical", "High", "Medium", "Low"];
const SEVERITY_KEYS: Record<string, string> = {
  Critical: "SECURITY_POSTURE.FINDING_LIST.SEVERITY_CRITICAL",
  High: "SECURITY_POSTURE.FINDING_LIST.SEVERITY_HIGH",
  Medium: "SECURITY_POSTURE.FINDING_LIST.SEVERITY_MEDIUM",
  Low: "SECURITY_POSTURE.FINDING_LIST.SEVERITY_LOW",
};

export interface ReportOptions {
  /** the search behind the report; open findings when omitted */
  criteria?: FindingSearch;
  /** a line under the title that says what is in it, e.g. the screen's filter */
  scope?: string;
}

/** Values from the server are text, never markup. */
function esc(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const severityRank = (s: string) => {
  const i = SEVERITY_ORDER.indexOf(s as Severity);
  return i < 0 ? SEVERITY_ORDER.length : i;
};

function dueText(f: Finding): string {
  if (!f.isOpen || !f.dueDate) return "—";
  const days = daysUntil(f.dueDate);
  const date = formatDate(f.dueDate);
  if (days === undefined) return date;
  if (days < 0) return `${date} · ${t("SECURITY_POSTURE.REPORT.LATE", { days: -days })}`;
  return date;
}

function buildHtml(findings: Finding[], controls: Map<string, Control>, scope: string, environment: string | undefined, owners: boolean): string {
  const today = new Date();
  const title = t("SECURITY_POSTURE.REPORT.TITLE");
  const fileTitle = `${title} ${today.getFullYear()}-${String(today.getMonth() + 1).padStart(2, "0")}-${String(today.getDate()).padStart(2, "0")}`;
  const counts = SEVERITY_ORDER.map((s) => ({ s, n: findings.filter((f) => f.severity === s).length }));
  const late = findings.filter((f) => f.isPastDue).length;
  const noOwner = findings.filter((f) => f.isOpen && !f.ownerId).length;

  const rows = findings
    .map((f, i) => {
      const guidance = controls.get(f.controlId)?.remediation?.guidance;
      return `<tr class="sev-${esc(f.severity.toLowerCase())}">
  <td class="num">${i + 1}</td>
  <td><span class="sev">${esc(t(SEVERITY_KEYS[f.severity] ?? f.severity))}</span></td>
  <td class="what"><b>${esc(f.title)}</b>
    <span class="meta">${esc(f.controlId)} · ${esc(f.assetName)} · ${esc(CATEGORY_LABELS[f.category] ?? f.category)}</span>
    ${guidance ? `<span class="fix"><i>${esc(t("SECURITY_POSTURE.REPORT.HOW_TO_FIX"))}:</i> ${esc(guidance)}</span>` : ""}</td>
  ${owners ? `<td class="nw">${esc(f.ownerName ?? t("SECURITY_POSTURE.REPORT.NO_OWNER"))}</td>` : ""}
  <td class="nw${f.isPastDue ? " late" : ""}">${esc(dueText(f))}</td>
  <td class="nw">${esc(STATE_LABELS[f.state] ?? f.state)}</td>
</tr>`;
    })
    .join("");

  return `<!DOCTYPE html>
<html lang="${esc(locale())}">
<head>
<meta charset="utf-8">
<title>${esc(fileTitle)}</title>
<style>
  @page { size: A4; margin: 14mm 12mm; }
  * { box-sizing: border-box; }
  body { margin: 0; font: 10pt/1.4 "Segoe UI", Inter, Roboto, "Helvetica Neue", Arial, sans-serif; color: #111827; }
  h1 { margin: 0 0 2mm; font-size: 18pt; }
  .sub { margin: 0 0 5mm; color: #4b5563; }
  .sum { display: flex; flex-wrap: wrap; gap: 3mm; margin: 0 0 5mm; padding: 0; list-style: none; }
  .sum li { padding: 2mm 3.5mm; border: 0.3mm solid #d1d5db; border-radius: 2mm; }
  .sum b { font-size: 13pt; margin-inline-end: 1mm; }
  table { width: 100%; border-collapse: collapse; }
  th { text-align: start; font-size: 8.5pt; text-transform: none; color: #4b5563; border-bottom: 0.4mm solid #111827; padding: 1.5mm 2mm; }
  td { vertical-align: top; padding: 2mm; border-bottom: 0.2mm solid #e5e7eb; }
  tr { break-inside: avoid; }
  thead { display: table-header-group; }
  .num { color: #6b7280; width: 7mm; }
  .what b { display: block; }
  .meta, .fix { display: block; font-size: 8.5pt; color: #4b5563; margin-top: 0.8mm; }
  .fix i { font-style: normal; font-weight: 600; color: #111827; }
  .sev { display: inline-block; padding: 0.4mm 2mm; border-radius: 4mm; font-size: 8.5pt; font-weight: 600; white-space: nowrap; border: 0.3mm solid currentColor; }
  .sev-critical .sev { color: #b91c1c; }
  .sev-high .sev { color: #b45309; }
  .sev-medium .sev { color: #1d4ed8; }
  .sev-low .sev { color: #4b5563; }
  .late { color: #b91c1c; font-weight: 600; }
  .nw, th { white-space: nowrap; }
  .empty { padding: 8mm 0; color: #4b5563; }
  footer { margin-top: 5mm; font-size: 8pt; color: #6b7280; }
</style>
</head>
<body>
  <h1>${esc(title)}</h1>
  <p class="sub">${esc([scope, environment, formatDate(today.toISOString())].filter(Boolean).join(" · "))}</p>
  <ul class="sum">
    <li><b>${findings.length}</b>${esc(t("SECURITY_POSTURE.REPORT.TOTAL"))}</li>
    ${counts
      .filter((c) => c.n)
      .map((c) => `<li><b>${c.n}</b>${esc(t(SEVERITY_KEYS[c.s]))}</li>`)
      .join("")}
    <li><b>${late}</b>${esc(t("SECURITY_POSTURE.REPORT.PAST_DUE"))}</li>
    ${owners ? `<li><b>${noOwner}</b>${esc(t("SECURITY_POSTURE.REPORT.WITHOUT_OWNER"))}</li>` : ""}
  </ul>
  ${
    findings.length
      ? `<table>
    <thead><tr>
      <th>#</th><th>${esc(t("SECURITY_POSTURE.REPORT.COL_SEVERITY"))}</th><th>${esc(t("SECURITY_POSTURE.REPORT.COL_FINDING"))}</th>
      ${owners ? `<th>${esc(t("SECURITY_POSTURE.REPORT.COL_OWNER"))}</th>` : ""}<th>${esc(t("SECURITY_POSTURE.REPORT.COL_DUE"))}</th><th>${esc(t("SECURITY_POSTURE.REPORT.COL_STATE"))}</th>
    </tr></thead>
    <tbody>${rows}</tbody>
  </table>`
      : `<p class="empty">${esc(t("SECURITY_POSTURE.REPORT.EMPTY"))}</p>`
  }
  <footer>${esc(t("SECURITY_POSTURE.REPORT.FOOTER"))}</footer>
</body>
</html>`;
}

/**
 * Loads the findings, builds the report and opens the print dialog, where "Save as PDF" makes the file.
 * The browser names the file after the document title ("Security findings 2026-12-07").
 */
export async function printFindingsReport(options: ReportOptions = {}): Promise<number> {
  const criteria: FindingSearch = { onlyOpen: true, ...options.criteria, skip: 0, take: MAX_FINDINGS };
  await loadPreviewFeatures();
  const [found, controls, summary] = await Promise.all([
    api.findings(criteria),
    api.controls().catch(() => [] as Control[]),
    api.summary().catch(() => undefined),
  ]);
  const findings = [...found.results].sort(
    (a, b) => severityRank(a.severity) - severityRank(b.severity) || Number(b.isPastDue) - Number(a.isPastDue) || a.title.localeCompare(b.title),
  );
  const html = buildHtml(findings, new Map(controls.map((c) => [c.id, c])), options.scope ?? t("SECURITY_POSTURE.REPORT.SCOPE_OPEN"), summary?.environment, previewFeatures.value);

  const frame = document.createElement("iframe");
  frame.setAttribute("aria-hidden", "true");
  frame.style.cssText = "position:fixed;right:0;bottom:0;width:0;height:0;border:0;visibility:hidden";
  document.body.appendChild(frame);
  const doc = frame.contentDocument;
  if (!doc || !frame.contentWindow) {
    frame.remove();
    throw new Error(t("SECURITY_POSTURE.REPORT.CANT_PRINT"));
  }
  doc.open();
  doc.write(html);
  doc.close();
  // let the frame lay out before printing; remove it once the dialog is closed
  await new Promise((r) => setTimeout(r, 150));
  const win = frame.contentWindow;
  win.addEventListener("afterprint", () => setTimeout(() => frame.remove(), 500), { once: true });
  win.focus();
  win.print();
  // a browser without afterprint still gets the frame removed
  setTimeout(() => frame.isConnected && frame.remove(), 120_000);
  return findings.length;
}
