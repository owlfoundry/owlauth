import { expect, test } from "vitest";

import { SUPPORTED_LOCALES } from "../../shared/i18n/locale";
import { catalogs } from "./index";
import type { ControlMessageKey } from "./en";

const placeholders = (message: string) => message.match(/\{[A-Za-z]\w*\}/gu)?.sort() ?? [];

test("all Console languages have complete, non-empty copy with matching placeholders", () => {
  expect(Object.keys(catalogs)).toEqual([...SUPPORTED_LOCALES]);
  const keys = (Object.keys(catalogs.en) as ControlMessageKey[]).sort();
  for (const locale of SUPPORTED_LOCALES) {
    const copy = catalogs[locale];
    expect(Object.keys(copy).sort(), locale).toEqual(keys);
    for (const key of keys) {
      expect(copy[key].trim(), `${locale}/${key}`).not.toBe("");
      expect(placeholders(copy[key]), `${locale}/${key}`).toEqual(placeholders(catalogs.en[key]));
    }
  }
});
