import { vi } from "vitest";

import { createControlApp } from "./bootstrap";
import { createControlRouter } from "./router";

it("resolves a deep link and handles real browser history without reading or writing browser storage", async () => {
  const previousUrl = window.location.href;
  const previousState: unknown = window.history.state;
  const entry = "/control/console/projects/p1/security/server-keys";
  window.history.replaceState(null, "", entry);
  const base = document.createElement("meta");
  base.name = "owlauth-control-base";
  base.content = "/control/";
  document.head.append(base);
  const storage = vi.spyOn(window, "sessionStorage", "get");
  const router = createControlRouter();
  try {
    expect(router.state.location.pathname).toBe(entry);
    expect(router.state.matches.at(-1)?.route.path).toBe("security/server-keys");
    await router.navigate("/status");
    expect(window.location.pathname).toBe("/control/console/status");
    await router.navigate(-1);
    expect(router.state.location.pathname).toBe(entry);
    window.dispatchEvent(new Event("pagehide"));
    expect(storage).not.toHaveBeenCalled();
  } finally {
    router.dispose();
    storage.mockRestore();
    base.remove();
    window.history.replaceState(previousState, "", previousUrl);
  }
});

it("removes a valid locale hint before tab links can inherit the initial query", async () => {
  const previousUrl = window.location.href;
  const previousState: unknown = window.history.state;
  const localeKey = "owlauth.console.locale";
  const previousLocale = window.localStorage.getItem(localeKey);
  const base = document.createElement("meta");
  base.name = "owlauth-control-base";
  base.content = "/control/";
  document.head.append(base);
  window.history.replaceState(
    null,
    "",
    "/control/console/projects/p1/settings?tag=1&lang=ja#panel",
  );
  const { initialLocale, router } = createControlApp();
  try {
    expect(initialLocale).toBe("ja");
    expect(window.localStorage.getItem(localeKey)).toBe("ja");
    expect(router.state.location.search).toBe("?tag=1");
    expect(router.state.location.hash).toBe("#panel");
    const search = new URLSearchParams(router.state.location.search);
    search.set("tab", "presentation");
    await router.navigate({ search: search.toString() }, { replace: true });
    expect(window.location.search).toBe("?tag=1&tab=presentation");
  } finally {
    router.dispose();
    base.remove();
    if (previousLocale === null) window.localStorage.removeItem(localeKey);
    else window.localStorage.setItem(localeKey, previousLocale);
    window.history.replaceState(previousState, "", previousUrl);
  }
});
