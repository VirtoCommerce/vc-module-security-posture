// Security Posture in the Admin Shell: the Security section (overview, findings, approvals, guard, compliance, rules, lab),
// a Home widget, menu counters and findings in the global search.
import { defineAppModule, registerDashboardWidget } from "@vc-shell/framework";
import { createApp, markRaw, type App } from "vue";
import { api, changeListeners } from "./api";
import * as locales from "./locales";
import * as blades from "./pages";
import { startListening } from "./telemetry";
import DemoTour from "./tour/DemoTour.vue";
import { setTourNavigator } from "./tour/tour";
import GuardWidget from "./widgets/GuardWidget.vue";
import PostureWidget from "./widgets/PostureWidget.vue";

const appModule = defineAppModule({ blades, locales });

registerDashboardWidget({
  id: "SecurityPostureWidget",
  name: "Security posture",
  component: markRaw(PostureWidget),
  size: { width: 4, height: 3 },
  position: { x: 0, y: 27 },
  permissions: ["security-posture:read"],
});

// Security Guard next to it: the mode in force and what waits for a second person
registerDashboardWidget({
  id: "SecurityGuardWidget",
  name: "Security Guard",
  component: markRaw(GuardWidget),
  size: { width: 4, height: 3 },
  position: { x: 4, y: 27 },
  permissions: ["security-posture:read"],
});

interface MenuCounters {
  refresh?(): void;
  register(counter: {
    itemId: string;
    hint: string;
    permission?: string | string[];
    tone?: "attention" | "total";
    hideWhenZero?: boolean;
    count(context: { signal: AbortSignal }): Promise<number>;
  }): void;
}

interface SearchItem {
  id: string;
  title: string;
  description?: string;
  icon?: string;
  badge?: string;
  execute(): void;
}

interface GlobalSearch {
  registerProvider(provider: {
    id: string;
    title: string;
    icon?: string;
    order?: number;
    permission?: string | string[];
    minLength?: number;
    aliases?: string[];
    search(query: string, context: { take: number; signal: AbortSignal }): Promise<SearchItem[] | { items: SearchItem[]; total?: number }>;
  }): void;
  openBlade(target: { route: string; workspace: string; blades?: { name: string; param?: string; options?: unknown }[] }): void;
}

export default {
  install(app: App) {
    appModule.install(app);
    startListening();

    const counters = app.config.globalProperties.$menuCounters as MenuCounters | undefined;
    // badges follow a decision at once; a short delay lets the server finish the follow-up assessment
    changeListeners.notify = () => setTimeout(() => counters?.refresh?.(), 800);
    counters?.register({
      itemId: "securityPostureFindings",
      hint: "SECURITY_POSTURE.MENU.COUNTER_FINDINGS",
      permission: "security-posture:read",
      tone: "attention",
      hideWhenZero: true,
      count: async () => {
        const [critical, regressed] = await Promise.all([
          api.findings({ onlyOpen: true, severities: ["Critical"], take: 0 }),
          api.findings({ states: ["Regressed"], take: 0 }),
        ]);
        return critical.totalCount + regressed.totalCount;
      },
    });
    // the counter needs the signed-in user's id; it is read once and kept
    let me: Promise<string | undefined> | undefined;
    const myId = () =>
      (me ??= fetch("/api/platform/security/currentuser", { credentials: "same-origin" })
        .then((r) => (r.ok ? r.json() : undefined))
        .then((u) => u?.id as string | undefined)
        .catch(() => undefined));
    counters?.register({
      itemId: "securityPostureMyFindings",
      hint: "SECURITY_POSTURE.MENU.COUNTER_MY_FINDINGS",
      permission: "security-posture:read",
      tone: "total",
      hideWhenZero: true,
      count: async () => {
        const id = await myId();
        return id ? (await api.findings({ onlyOpen: true, ownerId: id, take: 0 })).totalCount : 0;
      },
    });
    counters?.register({
      itemId: "securityPostureApprovals",
      hint: "SECURITY_POSTURE.MENU.COUNTER_APPROVALS",
      permission: "security-posture:approve",
      tone: "attention",
      hideWhenZero: true,
      count: async () => {
        // Guard requests count too; a server without the Guard API keeps the other two
        const [changes, risks, guard] = await Promise.all([
          api.changes(["PendingApproval"]),
          api.risks(["Pending"]),
          api.guardRequests({ states: ["Pending"], take: 0 }).catch(() => ({ totalCount: 0 })),
        ]);
        return changes.totalCount + risks.totalCount + guard.totalCount;
      },
    });

    const search = app.config.globalProperties.$globalSearch as GlobalSearch | undefined;

    // the demo tour floats over every blade, so it gets its own root on <body>
    setTourNavigator(search);
    const tourRoot = document.createElement("div");
    tourRoot.id = "security-posture-tour";
    document.body.appendChild(tourRoot);
    createApp(DemoTour).mount(tourRoot);

    search?.registerProvider({
      id: "security-posture-findings",
      title: "SECURITY_POSTURE.SEARCH.FINDINGS",
      icon: "lucide-shield-alert",
      order: 300,
      permission: "security-posture:read",
      minLength: 2,
      aliases: ["finding", "security", "control"],
      search: async (query, context) => {
        const result = await api.findings({ keyword: query, take: context.take, onlyOpen: false });
        return {
          total: result.totalCount,
          items: result.results.map((f) => ({
            id: f.id,
            title: f.title,
            description: `${f.controlId} · ${f.assetName} · ${f.state}`,
            icon: "lucide-shield-alert",
            badge: f.severity,
            execute: () =>
              search.openBlade({
                route: "/security-findings",
                workspace: "SecurityPostureFindings",
                blades: [{ name: "SecurityPostureFinding", param: f.id }],
              }),
          })),
        };
      },
    });
  },
};
