import { browserLocale, queryLocale } from "../../shared/i18n/locale";
import type { Locale } from "../../shared/i18n/locale";
import { readConsoleLocale, rememberConsoleLocale } from "./storage";

export function initializeConsoleLocale(): Locale {
  const url = new URL(window.location.href);
  const explicit = queryLocale(url.search);
  if (explicit === undefined) return readConsoleLocale() ?? browserLocale() ?? "en";

  rememberConsoleLocale(explicit);
  url.searchParams.delete("lang");
  window.history.replaceState(window.history.state, "", url);
  return explicit;
}
