import { vi } from "vitest";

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
