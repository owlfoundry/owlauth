import { expect, test } from "vitest";

import { formatDateTime, formatDuration, interpolate } from "./format";
import { splitMessage } from "./messages";
import { normalizeLocale, resolveInitialLocale } from "./locale";

test.each(["zh", "zh-CN", "zh-Hans", "zh-SG", "zh-TW", "ZH-hK"])(
  "normalizes %s to Simplified Chinese",
  (locale) => {
    expect(normalizeLocale(locale)).toBe("zh-CN");
  },
);

test("resolves query overrides, then the first supported browser language, then English", () => {
  const preferences = { languages: ["fr", "en-GB", "zh-HK"], language: "zh-CN" };
  expect(resolveInitialLocale("?lang=zh-Hans", preferences)).toBe("zh-CN");
  expect(resolveInitialLocale("?lang=de", preferences)).toBe("en");
  expect(resolveInitialLocale("", { languages: ["fr", "zh-TW"], language: "en" })).toBe("zh-CN");
  expect(resolveInitialLocale("", { languages: ["fr"], language: "zh-SG" })).toBe("zh-CN");
  expect(resolveInitialLocale("", { languages: ["fr"], language: "de" })).toBe("en");
  expect(normalizeLocale("english")).toBeUndefined();
});

test("interpolates own parameters as plain text without recursively interpreting values", () => {
  expect(interpolate("{user}: {count} ({user})", { user: "<{count}>", count: 0 })).toBe(
    "<{count}>: 0 (<{count}>)",
  );
  expect(interpolate("{constructor} {missing}")).toBe("{constructor} {missing}");
  expect(splitMessage("收到 {slot} 后继续。", "slot")).toEqual(["收到 ", " 后继续。"]);
});

test("formats durations and local date-time in both languages", () => {
  expect(formatDuration(93_600, "en")).toBe("1d 2h");
  expect(formatDuration(93_661, "zh-CN")).toBe("1天 2小时 1分 1秒");
  expect(formatDuration(0, "zh-CN")).toBe("0秒");
  expect(formatDuration(-1, "en")).toBe("—");
  const value = new Date(2026, 4, 5, 12, 30);
  for (const locale of ["en", "zh-CN"] as const) {
    expect(formatDateTime(value, locale)).toBe(
      new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short" }).format(value),
    );
  }
  expect(formatDateTime(value, "zh-CN")).not.toBe(formatDateTime(value, "en"));
  expect(formatDateTime("invalid", "zh-CN")).toBeUndefined();
});
