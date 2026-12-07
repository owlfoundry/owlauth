export const SUPPORTED_LOCALES = [
  "en",
  "zh-CN",
  "zh-TW",
  "ja",
  "ko",
  "es",
  "pt-BR",
  "fr",
  "de",
  "ar",
] as const;
export type Locale = (typeof SUPPORTED_LOCALES)[number];

export const localeNames: Record<Locale, string> = {
  en: "English",
  "zh-CN": "简体中文",
  "zh-TW": "繁體中文",
  ja: "日本語",
  ko: "한국어",
  es: "Español",
  "pt-BR": "Português (Brasil)",
  fr: "Français",
  de: "Deutsch",
  ar: "العربية",
};

export function normalizeLocale(raw: string | null | undefined): Locale | undefined {
  if (!raw || raw.length > 64) return undefined;
  const tag = raw.trim().toLowerCase();
  if (!/^[a-z0-9]{1,8}(?:-[a-z0-9]{1,8})*$/u.test(tag)) return undefined;
  const [primary, ...subtags] = tag.split("-");
  if (primary === "zh") {
    return subtags.some((part) => ["hant", "tw", "hk", "mo"].includes(part)) ? "zh-TW" : "zh-CN";
  }
  if (primary === "pt") return "pt-BR";
  return SUPPORTED_LOCALES.find((candidate) => candidate === primary);
}

export function browserLocale(
  preferences: Pick<Navigator, "languages" | "language"> = navigator,
): Locale | undefined {
  return [...preferences.languages, preferences.language]
    .map(normalizeLocale)
    .find((locale) => locale !== undefined);
}

export function queryLocale(search = window.location.search): Locale | undefined {
  return normalizeLocale(new URLSearchParams(search).get("lang"));
}

export function applyDocumentLocale(locale: Locale) {
  document.documentElement.lang = locale;
  document.documentElement.dir = locale === "ar" ? "rtl" : "ltr";
}
