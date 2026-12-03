export const SUPPORTED_LOCALES = ["en", "zh-CN"] as const;
export type Locale = (typeof SUPPORTED_LOCALES)[number];

export function normalizeLocale(raw: string | null | undefined): Locale | undefined {
  const primary = raw?.trim().toLowerCase().split("-", 1)[0];
  return primary === "zh" ? "zh-CN" : primary === "en" ? "en" : undefined;
}

export function resolveInitialLocale(
  search = window.location.search,
  preferences: Pick<Navigator, "languages" | "language"> = navigator,
): Locale {
  const explicit = normalizeLocale(new URLSearchParams(search).get("lang"));
  if (explicit !== undefined) return explicit;
  for (const language of [...preferences.languages, preferences.language]) {
    const locale = normalizeLocale(language);
    if (locale !== undefined) return locale;
  }
  return "en";
}
