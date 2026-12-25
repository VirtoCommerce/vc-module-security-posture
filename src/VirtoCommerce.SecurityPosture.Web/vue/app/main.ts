// Security Posture as a standalone vc-shell application for platforms without the Admin Shell (Stable 14, 3.1007).
// The platform serves it at /apps/security-posture/ (module.manifest <apps>) and lists it in the Apps menu.
// It signs in with the platform cookie (/api/platform/security/login), so the module's same-origin API calls work as in
// the Admin Shell; a user already signed in to the Commerce Manager opens it without signing in again.
import VirtoShellFramework, { addMenuItem, notification, useLanguages, useUser } from "@vc-shell/framework";
import { createApp } from "vue";
import { RouterView } from "vue-router";
import SecurityPosture from "../src/modules";
import { router } from "./router";

import "@vc-shell/framework/dist/index.css";

const read = "security-posture:read";
const section = { id: "security-posture", title: "SECURITY_POSTURE.MENU.SECTION", icon: "lucide-shield-check", priority: 10, permissions: read };

function addMenu() {
  const items: [string, string, string, string][] = [
    ["SECURITY_POSTURE.MENU.OVERVIEW", "/security-posture", "SecurityPostureOverview", "lucide-gauge"],
    ["SECURITY_POSTURE.MENU.FINDINGS", "/security-findings", "SecurityPostureFindings", "lucide-list-checks"],
    ["SECURITY_POSTURE.MENU.APPROVALS", "/security-approvals", "SecurityPostureApprovals", "lucide-user-check"],
    ["SECURITY_POSTURE.MENU.GUARD", "/security-guard", "SecurityPostureGuard", "lucide-shield"],
    ["SECURITY_POSTURE.MENU.COMPLIANCE", "/security-compliance", "SecurityPostureCompliance", "lucide-badge-check"],
    ["SECURITY_POSTURE.MENU.RULES", "/security-rules", "SecurityPostureRules", "lucide-book-open"],
  ];
  items.forEach(([title, url, routeId, icon], index) =>
    addMenuItem({ title, url, routeId, icon, priority: index, permissions: read, groupConfig: section }),
  );
}

async function startApp() {
  const { loadUser } = useUser();
  try {
    await loadUser();
  } catch (e) {
    console.log(e);
  }

  const { currentLocale, setLocale } = useLanguages();
  const app = createApp(RouterView);

  app.use(VirtoShellFramework, {
    router,
    i18n: {
      locale: import.meta.env.APP_I18N_LOCALE || "en",
      fallbackLocale: import.meta.env.APP_I18N_FALLBACK_LOCALE || "en",
    },
  });
  app.use(router);
  app.use(SecurityPosture);
  addMenu();

  setLocale(currentLocale.value);

  app.config.errorHandler = (err: unknown) => {
    notification.error((err as Error).toString(), { timeout: 5000 });
  };

  await router.isReady();
  app.mount("#app");
}

startApp();
