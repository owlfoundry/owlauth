import { normalizeLocale } from "../../shared/i18n/locale";
import type { Locale } from "../../shared/i18n/locale";

// The Control Console may remember only this non-secret UI preference.
export function readConsoleLocale(): Locale | undefined {
  try {
    return normalizeLocale(window.localStorage.getItem("owlauth.console.locale"));
  } catch {
    return undefined;
  }
}

export function rememberConsoleLocale(locale: Locale) {
  const normalized = normalizeLocale(locale);
  if (normalized === undefined) return;
  try {
    window.localStorage.setItem("owlauth.console.locale", normalized);
  } catch {
    // The in-memory language still works when storage is disabled.
  }
}
