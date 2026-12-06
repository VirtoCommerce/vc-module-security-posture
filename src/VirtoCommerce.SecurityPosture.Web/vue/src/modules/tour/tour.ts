// Demo tour: a guided walk over the live Security screens for partner demos. Each step opens its screen,
// waits for its anchor ([data-tour=…]) and shows a caption next to it. Nothing is clicked or changed except
// opening screens.
import { reactive } from "vue";
import { api } from "../api";
import { t } from "../i18n";

export interface TourNavigator {
  openBlade(target: { route: string; workspace: string; blades?: { name: string; param?: string; options?: unknown }[] }): void;
}

type View = "overview" | "findings" | "finding" | "approvals" | "guard" | "compliance" | "rules" | "rule-sources" | "history" | "lab";

export interface TourStep {
  view: View;
  target: string;
  /** shown when the target isn't there, e.g. nothing waits for approval */
  fallback?: string;
  /** names the step's texts: SECURITY_POSTURE.TOUR.STEP_<id>_TITLE and STEP_<id>_TEXT */
  id: string;
}

const VIEWS: Record<Exclude<View, "finding" | "history" | "rule-sources">, { route: string; workspace: string }> = {
  overview: { route: "/security-posture", workspace: "SecurityPostureOverview" },
  findings: { route: "/security-findings", workspace: "SecurityPostureFindings" },
  approvals: { route: "/security-approvals", workspace: "SecurityPostureApprovals" },
  guard: { route: "/security-guard", workspace: "SecurityPostureGuard" },
  compliance: { route: "/security-compliance", workspace: "SecurityPostureCompliance" },
  rules: { route: "/security-rules", workspace: "SecurityPostureRules" },
  lab: { route: "/security-lab", workspace: "SecurityPostureLab" },
};

export const STEPS: TourStep[] = [
  {
    view: "overview",
    target: "hero",
    id: "HERO",
  },
  {
    view: "overview",
    target: "kpis",
    id: "KPIS",
  },
  {
    view: "overview",
    target: "actions",
    id: "ACTIONS",
  },
  {
    view: "overview",
    target: "categories",
    id: "CATEGORIES",
  },
  {
    view: "findings",
    target: "findings-list",
    id: "FINDINGS_LIST",
  },
  {
    view: "finding",
    target: "finding-status",
    id: "FINDING_STATUS",
  },
  {
    view: "finding",
    target: "finding-actions",
    id: "FINDING_ACTIONS",
  },
  {
    view: "finding",
    target: "finding-why",
    id: "FINDING_WHY",
  },
  {
    view: "finding",
    target: "finding-history",
    id: "FINDING_HISTORY",
  },
  {
    view: "approvals",
    target: "approval",
    fallback: "approvals-page",
    id: "APPROVAL",
  },
  {
    view: "approvals",
    target: "guard-requests",
    fallback: "approvals-page",
    id: "GUARD_REQUESTS",
  },
  {
    view: "guard",
    target: "guard-levels",
    id: "GUARD_LEVELS",
  },
  {
    view: "guard",
    target: "guard-needs",
    id: "GUARD_NEEDS",
  },
  {
    view: "guard",
    target: "guard-events",
    id: "GUARD_EVENTS",
  },
  {
    view: "guard",
    target: "guard-rules-widget",
    id: "GUARD_RULES",
  },
  {
    view: "compliance",
    target: "coverage",
    id: "COVERAGE",
  },
  {
    view: "compliance",
    target: "evidence",
    id: "EVIDENCE",
  },
  {
    view: "rules",
    target: "rules-active",
    id: "RULES_ACTIVE",
  },
  {
    view: "rule-sources",
    target: "source-github",
    fallback: "source",
    id: "SOURCE_GITHUB",
  },
  {
    view: "history",
    target: "history",
    id: "HISTORY",
  },
  {
    view: "overview",
    target: "ask",
    id: "ASK",
  },
  {
    view: "lab",
    target: "lab-scenarios",
    id: "LAB_SCENARIOS",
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
      const openFindings = await api.findings({ onlyOpen: true, take: 1 }).catch(() => undefined);
      findingId = openFindings?.results[0]?.id;
    }
    nav.openBlade({ ...VIEWS.findings, blades: findingId ? [{ name: "SecurityPostureFinding", param: findingId }] : [] });
  } else if (view === "history") {
    nav.openBlade({ ...VIEWS.overview, blades: [{ name: "SecurityPostureAssessments" }] });
  } else if (view === "rule-sources") {
    nav.openBlade({ ...VIEWS.rules, blades: [{ name: "SecurityPostureRuleSources" }] });
  } else {
    nav.openBlade(VIEWS[view]);
  }
  currentView = view;
}

// Blade widgets are rendered by the shell, which doesn't pass data-tour through; they are found by their widget id.
const WIDGET_ANCHORS: Record<string, string> = {
  "guard-rules-widget": "SecurityPostureGuardRulesWidget",
  "finding-history": "SecurityPostureFindingHistoryWidget",
};

/** the first visible match: in a list (approvals, sources) the top item */
export function findAnchor(name: string): HTMLElement | undefined {
  const widget = WIDGET_ANCHORS[name];
  const selector = widget ? `[data-tour="${name}"], [data-widget-id="${widget}"]` : `[data-tour="${name}"]`;
  const all = [...document.querySelectorAll<HTMLElement>(selector)].filter((e) => {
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
  while (mine === run && Date.now() - started < 8000) {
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

export const stepTitle = (step: TourStep) => t(`SECURITY_POSTURE.TOUR.STEP_${step.id}_TITLE`);
export const stepText = (step: TourStep) => t(`SECURITY_POSTURE.TOUR.STEP_${step.id}_TEXT`);

/** reading time for autoplay: about 2.6 words a second of the translated text, at least 5 s */
export const readingMs = (step: TourStep) => Math.max(5000, ((stepTitle(step) + " " + stepText(step)).split(/\s+/).length / 2.6) * 1000 + 1200);
