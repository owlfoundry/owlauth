import { expect, test } from "vitest";

import { en } from "./en";
import { zhCN } from "./zh-CN";

const placeholders = (message: string) => [...new Set(message.match(/\{[A-Za-z][\w]*\}/gu))].sort();

test("control catalogs have the same non-empty messages and placeholder sets", () => {
  expect(Object.keys(zhCN).sort()).toEqual(Object.keys(en).sort());
  for (const key of Object.keys(en) as (keyof typeof en)[]) {
    expect(en[key].trim(), key).not.toBe("");
    expect(zhCN[key].trim(), key).not.toBe("");
    expect(placeholders(zhCN[key]), key).toEqual(placeholders(en[key]));
  }
});
