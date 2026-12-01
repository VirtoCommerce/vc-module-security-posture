// Translations for the Security screens. Keys live under SECURITY_POSTURE.* in locales/<lang>.json; the Admin Shell
// merges them into its i18n instance (defineAppModule({ locales })) and switches the language for us.
import { i18n } from "@vc-shell/framework";

type Named = Record<string, unknown>;

/** Translated text; reactive in templates and computed values, so a language switch updates the screen. */
export function t(key: string, named?: Named): string {
  return i18n.global.t(key, named ?? {}) as string;
}

/** The current UI language, for dates and numbers (Intl). */
export function locale(): string {
  const value = i18n.global.locale as unknown;
  return (typeof value === "string" ? value : (value as { value?: string })?.value) || "en";
}
