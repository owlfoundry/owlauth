import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { StrictMode } from "react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";

import { LanguageSwitcher } from "../../shared/ui";
import { initializeConsoleLocale } from "../i18n/locale";
import { ControlRoot } from "./ControlRoot";

const key = "owlauth.console.locale";

function mount() {
  return render(
    <StrictMode>
      <ControlRoot initialLocale={initializeConsoleLocale()}>
        <LanguageSwitcher />
      </ControlRoot>
    </StrictMode>,
  );
}

beforeEach(() => {
  window.localStorage.clear();
  window.history.replaceState(null, "", "/console/");
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  window.localStorage.clear();
  window.history.replaceState(null, "", "/");
});

test("prefers the URL, cleans only lang, and reloads the last choice without a query", () => {
  window.localStorage.setItem(key, "zh-CN");
  vi.spyOn(navigator, "languages", "get").mockReturnValue(["es"]);
  const state = { keep: true };
  window.history.replaceState(state, "", "/console/?tab=provider&lang=ja-JP&tag=1&tag=2#section");
  const first = mount();
  expect(screen.getByRole("combobox", { name: "言語" })).toHaveValue("ja");
  expect(document.title).toBe("OwlAuth 管理コンソール");
  expect(window.history.state).toEqual(state);
  expect(window.location.search).toBe("?tab=provider&tag=1&tag=2");
  expect(window.location.hash).toBe("#section");
  expect(window.localStorage.getItem(key)).toBe("ja");

  fireEvent.change(screen.getByRole("combobox", { name: "言語" }), { target: { value: "ar" } });
  expect(document.documentElement).toHaveAttribute("dir", "rtl");
  expect(document.documentElement).toHaveAttribute("lang", "ar");
  expect(document.title).toBe("لوحة تحكم OwlAuth");
  expect(window.location.search).toBe("?tab=provider&tag=1&tag=2");
  expect(window.localStorage.length).toBe(1);
  expect(window.localStorage.getItem(key)).toBe("ar");
  first.unmount();
  mount();
  expect(screen.getByRole("combobox", { name: "اللغة" })).toHaveValue("ar");
  fireEvent.change(screen.getByRole("combobox", { name: "اللغة" }), { target: { value: "en" } });
  expect(document.documentElement).toHaveAttribute("dir", "ltr");
  expect(document.title).toBe("OwlAuth Control Console");
});

test("falls back to browser language, then English, when the preference is invalid", () => {
  const languages = vi.spyOn(navigator, "languages", "get").mockReturnValue(["it", "zh-Hant-TW"]);
  const language = vi.spyOn(navigator, "language", "get").mockReturnValue("it");
  window.localStorage.setItem(key, "not-supported");
  window.history.replaceState(null, "", "/console/?lang=invalid#section");
  const first = mount();
  expect(screen.getByRole("combobox", { name: "語言" })).toHaveValue("zh-TW");
  expect(window.location.search).toBe("?lang=invalid");
  first.unmount();
  languages.mockReturnValue(["it"]);
  language.mockReturnValue("it");
  mount();
  expect(screen.getByRole("combobox", { name: "Language" })).toHaveValue("en");
});

test("uses explicit and manually selected locales even when storage is inaccessible", () => {
  window.history.replaceState(null, "", "/console/?lang=ar#section");
  vi.spyOn(window, "localStorage", "get").mockImplementation(() => {
    throw new DOMException("Denied", "SecurityError");
  });
  mount();
  expect(window.location.search).toBe("");
  const select = screen.getByRole("combobox", { name: "اللغة" });
  act(() => {
    fireEvent.change(select, { target: { value: "ja" } });
  });
  expect(screen.getByRole("combobox", { name: "言語" })).toHaveValue("ja");
  expect(window.location.hash).toBe("#section");
});
