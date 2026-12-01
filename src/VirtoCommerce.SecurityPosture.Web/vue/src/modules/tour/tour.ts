// Demo tour: a guided walk over the live Security screens for partner demos. Each step opens its screen,
// waits for its anchor ([data-tour=…]) and shows a caption next to it. Nothing is clicked or changed except
// opening screens and switching the Rules tab.
import { reactive } from "vue";
import { api } from "../api";

export interface TourNavigator {
  openBlade(target: { route: string; workspace: string; blades?: { name: string; param?: string; options?: unknown }[] }): void;
}

type View = "overview" | "findings" | "finding" | "approvals" | "compliance" | "rules" | "history" | "lab";

export interface TourStep {
  view: View;
  target: string;
  /** shown when the target isn't there, e.g. nothing waits for approval */
  fallback?: string;
  title: string;
  text: string;
  /** run after the screen opened, before the anchor is looked up */
  prepare?: () => void;
}

const VIEWS: Record<Exclude<View, "finding" | "history">, { route: string; workspace: string }> = {
  overview: { route: "/security-posture", workspace: "SecurityPostureOverview" },
  findings: { route: "/security-findings", workspace: "SecurityPostureFindings" },
  approvals: { route: "/security-approvals", workspace: "SecurityPostureApprovals" },
  compliance: { route: "/security-compliance", workspace: "SecurityPostureCompliance" },
  rules: { route: "/security-rules", workspace: "SecurityPostureRules" },
  lab: { route: "/security-lab", workspace: "SecurityPostureLab" },
};

function clickTab(label: string) {
  const tab = [...document.querySelectorAll<HTMLElement>('[data-tour="rules-tabs"] [role="tab"]')].find((b) => b.textContent?.trim().startsWith(label));
  if (tab && tab.getAttribute("aria-selected") !== "true") tab.click();
}

export const STEPS: TourStep[] = [
  {
    view: "overview",
    target: "hero",
    title: "Security posture at a glance",
    text: "One score for the whole installation, against your target, with this week's change. Every assessment checks the platform's real settings, users, API keys and module versions.",
  },
  {
    view: "overview",
    target: "kpis",
    title: "What needs attention now",
    text: "Critical, regressed, past due and waiting for approval. Each number opens the list behind it in one click.",
  },
  {
    view: "overview",
    target: "actions",
    title: "Top actions, ranked by impact",
    text: "The fixes that raise the score most, with owner and due date, so the security officer knows where to start.",
  },
  {
    view: "overview",
    target: "categories",
    title: "Scores by area",
    text: "Identity, API keys, OAuth apps, AI agents, modules and configuration, each with its own score and open findings.",
  },
  {
    view: "findings",
    target: "findings-list",
    title: "Findings",
    text: "Filter by state and severity, search by control, asset or owner. In a narrow window or on a phone the table becomes cards, with the same actions.",
  },
  {
    view: "finding",
    target: "finding-status",
    title: "A finding explains itself",
    text: "Severity, state, regressions and the points the score gains when it is fixed.",
  },
  {
    view: "finding",
    target: "finding-actions",
    title: "Act in one place",
    text: "Request an automatic fix, assign an owner, or accept the risk until a date. Fixes to platform settings are applied by the module after approval.",
  },
  {
    view: "finding",
    target: "finding-why",
    title: "Why it matters and how to fix",
    text: "Plain-language reasoning and remediation come from the rule pack, mapped to PCI DSS, ISO 27001 and other frameworks.",
  },
  {
    view: "finding",
    target: "finding-history",
    title: "A full audit trail",
    text: "Who found, assigned, fixed and verified it, and when. The next assessment confirms the fix or marks a regression.",
  },
  {
    view: "approvals",
    target: "approval",
    fallback: "approvals-page",
    title: "Four-eyes approval",
    text: "Fixes and risk acceptances wait for a second person. The requester can't approve their own change; the approver sees the exact before and after.",
  },
  {
    view: "compliance",
    target: "coverage",
    title: "Compliance coverage",
    text: "Each framework shows which requirements pass, fail or aren't covered by a control, and links to the findings behind them.",
  },
  {
    view: "compliance",
    target: "evidence",
    title: "Evidence for auditors",
    text: "Hash-chained evidence packs: the same period always gives the same hash. Exporting takes three clicks.",
  },
  {
    view: "rules",
    target: "rules-active",
    title: "Rules as code",
    text: "Controls are YAML rule packs with CEL expressions. A new version is staged, shown as a dry-run diff of what would change, and activated with approval.",
    prepare: () => clickTab("Updates"),
  },
  {
    view: "rules",
    target: "source-github",
    fallback: "source",
    title: "Connected to GitHub",
    text: "Rule packs come from a GitHub repository, and GitHub Advisories, OSV and CISA KEV flag vulnerable module versions. Your own repository works the same way.",
    prepare: () => clickTab("Sources"),
  },
  {
    view: "history",
    target: "history",
    title: "Assessment history",
    text: "Every run with its trigger: schedule, a change, an agent or a person. Runs that change nothing are not stored, so the history stays readable.",
  },
  {
    view: "overview",
    target: "ask",
    title: "Ask your AI agent",
    text: "The same posture is available to Claude and other agents through MCP at /admin/mcp: a weekly brief, triage, a fix request. Approvals stay with people.",
  },
  {
    view: "lab",
    target: "lab-scenarios",
    title: "Lab: an emulator for demos and tests",
    text: "Put the module into a known situation, such as a post-deploy regression or stale integrations, then measure clicks and time for the UI and for the agent.",
  },
];

export const tour = reactive({
  active: false,
  index: 0,
  playing: false,
  /** the anchor's box, or undefined while it isn't found (the caption is centered then) */
  rect: undefined as DOMRect | undefined,
  searching: false,
});

let nav: TourNavigator | undefined;
let currentView: View | undefined;
let findingId: string | undefined;
let run = 0;

export function setTourNavigator(n: TourNavigator | undefined) {
  nav = n;
}

async function open(view: View) {
  if (!nav || view === currentView) return;
  if (view === "finding") {
    if (!findingId) {
      const open = await api.findings({ onlyOpen: true, take: 1 }).catch(() => undefined);
      findingId = open?.results[0]?.id;
    }
    nav.openBlade({ ...VIEWS.findings, blades: findingId ? [{ name: "SecurityPostureFinding", param: findingId }] : [] });
  } else if (view === "history") {
    nav.openBlade({ ...VIEWS.overview, blades: [{ name: "SecurityPostureAssessments" }] });
  } else {
    nav.openBlade(VIEWS[view]);
  }
  currentView = view;
}

/** the first visible match: in a list (approvals, sources) the top item */
export function findAnchor(name: string): HTMLElement | undefined {
  const all = [...document.querySelectorAll<HTMLElement>(`[data-tour="${name}"]`)].filter((e) => {
    const r = e.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  });
  return all[0];
}

function scrollParent(el: HTMLElement): HTMLElement | undefined {
  for (let p = el.parentElement; p; p = p.parentElement) {
    const overflow = getComputedStyle(p).overflowY;
    if ((overflow === "auto" || overflow === "scroll") && p.scrollHeight > p.clientHeight) return p;
  }
  return undefined;
}

/** scrolls the anchor into the part of the screen the caption leaves free: above the bottom sheet on a phone;
 *  a tall anchor starts at the top so its heading stays visible */
function reveal(el: HTMLElement) {
  const box = scrollParent(el);
  const r = el.getBoundingClientRect();
  const top = (box?.getBoundingClientRect().top ?? 0) + 12;
  const bottom = window.innerWidth < 640 ? window.innerHeight - 260 : window.innerHeight - 24;
  const free = bottom - top;
  const wanted = r.height > free ? top : top + (free - r.height) / 2;
  (box ?? document.scrollingElement ?? document.documentElement).scrollBy({ top: r.top - wanted, behavior: "smooth" });
}

export async function showStep(index: number) {
  const mine = ++run;
  tour.index = Math.max(0, Math.min(index, STEPS.length - 1));
  const step = STEPS[tour.index];
  tour.rect = undefined;
  tour.searching = true;
  // the presenter may have clicked elsewhere: reopen the screen unless the anchor is already in view
  if (step.view !== currentView || !findAnchor(step.target)) {
    currentView = undefined;
    await open(step.view);
  }
  const started = Date.now();
  let prepared = false;
  while (mine === run && Date.now() - started < 8000) {
    if (!prepared && step.prepare && document.querySelector('[data-tour="rules-tabs"]')) {
      step.prepare();
      prepared = true;
    }
    // the fallback counts only after a short wait, so a slow list still gets its own anchor
    const el = findAnchor(step.target) ?? (step.fallback && Date.now() - started > 1500 ? findAnchor(step.fallback) : undefined);
    if (el) {
      reveal(el);
      await new Promise((r) => setTimeout(r, 450));
      break;
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  if (mine === run) tour.searching = false;
}

export function startTour(from = 0) {
  currentView = undefined;
  findingId = undefined;
  tour.active = true;
  tour.playing = false;
  void showStep(from);
}

export function stopTour() {
  run++;
  tour.active = false;
  tour.playing = false;
  tour.rect = undefined;
}

export const next = () => (tour.index < STEPS.length - 1 ? showStep(tour.index + 1) : stopTour());
export const back = () => tour.index > 0 && showStep(tour.index - 1);

/** reading time for autoplay: about 2.6 words a second, at least 5 s */
export const readingMs = (step: TourStep) => Math.max(5000, ((step.title + " " + step.text).split(/\s+/).length / 2.6) * 1000 + 1200);
