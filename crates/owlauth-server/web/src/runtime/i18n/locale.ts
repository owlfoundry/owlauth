import { browserLocale, queryLocale } from "../../shared/i18n/locale";
import type { Locale } from "../../shared/i18n/locale";

export function resolveHostedLocale(
  uiLocale?: Locale | null,
  projectLocale?: Locale,
  search = window.location.search,
  preferences: Pick<Navigator, "languages" | "language"> = navigator,
): Locale {
  return queryLocale(search) ?? uiLocale ?? browserLocale(preferences) ?? projectLocale ?? "en";
}

export function rememberHostedLocale(locale: Locale) {
  const url = new URL(window.location.href);
  url.searchParams.set("lang", locale);
  window.history.replaceState(window.history.state, "", url);
}
