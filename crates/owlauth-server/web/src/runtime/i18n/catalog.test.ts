import { expect, test } from "vitest";

import { catalogs } from "./catalogs";
import { catalogs as shared } from "../../shared/i18n/catalogs";
import { SUPPORTED_LOCALES, type Locale } from "../../shared/i18n/locale";
import { resolveHostedLocale } from "./locale";

const placeholders = (message: string) => message.match(/\{[A-Za-z][\w]*\}/gu)?.sort() ?? [];

test("all Hosted catalogs have the same non-empty messages and placeholders", () => {
  const sets: readonly Record<Locale, Record<string, string>>[] = [catalogs, shared];
  for (const set of sets) {
    expect(Object.keys(set)).toEqual([...SUPPORTED_LOCALES]);
    const source = Object.entries(set.en);
    for (const [locale, entries] of Object.entries(set)) {
      const copy: Record<string, string> = entries;
      expect(Object.keys(copy).sort(), locale).toEqual(Object.keys(set.en).sort());
      for (const [key, english] of source) {
        const message = copy[key] ?? "";
        expect(message.trim(), `${locale}/${key}`).not.toBe("");
        expect(placeholders(message), `${locale}/${key}`).toEqual(placeholders(english));
      }
    }
  }
});

test("Hosted language negotiation distinguishes Traditional Chinese and honors ordered preferences", () => {
  const preferences = { languages: ["it", "zh-Hant-HK", "de"], language: "es" };
  expect(resolveHostedLocale("ar", "ja", "?lang=pt-PT", preferences)).toBe("pt-BR");
  expect(resolveHostedLocale("ar", "ja", "?lang=it", preferences)).toBe("ar");
  expect(resolveHostedLocale(null, "ja", "", preferences)).toBe("zh-TW");
  expect(resolveHostedLocale(null, "ja", "", { languages: ["it"], language: "it" })).toBe("ja");
  expect(resolveHostedLocale(null, "ja", "", { ...preferences, languages: [] })).toBe("es");
});
