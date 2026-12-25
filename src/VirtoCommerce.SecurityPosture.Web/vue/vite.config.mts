import path from "node:path";

// Stable 14 has no Admin Shell: the screens are a standalone vc-shell application. The platform serves the module's
// Content/security-posture/ folder at /apps/security-posture/ (module.manifest <apps>, default content path).
const base = "/apps/security-posture/";
process.env.APP_BASE_PATH = base;

const { getApplicationConfiguration } = await import("@vc-shell/config-generator");

export default getApplicationConfiguration({
  root: path.resolve(__dirname, "app"),
  base,
  publicDir: path.resolve(__dirname, "app/public"),
  build: {
    outDir: path.resolve(__dirname, "../Content/security-posture"),
    emptyOutDir: true,
  },
});
