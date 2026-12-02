import { act, fireEvent, render, screen } from "@testing-library/react";
import { vi } from "vitest";

import type { ControlApi } from "../api/client";
import { ControlSessionProvider, useControlSession } from "./ControlSessionProvider";

beforeEach(() => {
  const meta = document.createElement("meta");
  meta.name = "owlauth-control-base";
  meta.content = "/control/";
  document.head.append(meta);
});
afterEach(() => {
  document.querySelector('meta[name="owlauth-control-base"]')?.remove();
  vi.unstubAllGlobals();
});

function mountSession() {
  let cleanup: (() => void) | undefined;
  let api: ControlApi | undefined;
  function Probe() {
    const { state, unlock, lock } = useControlSession();
    return (
      <>
        <p>{state.status}</p>
        <button type="button" onClick={() => void unlock("operator-test")}>
          Unlock
        </button>
        <button type="button" onClick={lock}>
          Lock
        </button>
        {state.status === "unlocked" && (
          <button
            type="button"
            onClick={() => {
              const queries = state.queries;
              queries.setQueryData(["scoped", "resource"], { private: true });
              const cancel = vi.spyOn(queries, "cancelQueries");
              const clear = vi.spyOn(queries, "clear");
              expect(queries.getDefaultOptions().mutations?.retry).toBe(false);
              api = state.api;
              cleanup = () => {
                expect(cancel).toHaveBeenCalledOnce();
                expect(clear).toHaveBeenCalledOnce();
                expect(queries.getQueryCache().getAll()).toEqual([]);
              };
            }}
          >
            Prime cache
          </button>
        )}
      </>
    );
  }
  render(
    <ControlSessionProvider>
      <Probe />
    </ControlSessionProvider>,
  );
  return {
    cacheClean() {
      expect(cleanup).toBeDefined();
      cleanup?.();
    },
    api() {
      if (api === undefined) throw new Error("Session was not primed");
      return api;
    },
  };
}

function mockServer() {
  const fetcher = vi.fn(() =>
    Promise.resolve(
      Response.json({ deployment_id: "d1", api_version: "v1", capabilities: ["projects"] }),
    ),
  );
  vi.stubGlobal("fetch", fetcher);
  return fetcher;
}
async function unlockAndPrime() {
  fireEvent.click(screen.getByRole("button", { name: "Unlock" }));
  fireEvent.click(await screen.findByRole("button", { name: "Prime cache" }));
}

it.each(["lock", "pagehide", "bfcache"] as const)(
  "disposes on %s and synchronously removes the previous query cache",
  async (reason) => {
    const fetcher = mockServer();
    const session = mountSession();
    await unlockAndPrime();
    switch (reason) {
      case "lock":
        fireEvent.click(screen.getByRole("button", { name: "Lock" }));
        break;
      case "pagehide":
        fireEvent(window, new Event("pagehide"));
        break;
      case "bfcache": {
        fireEvent(window, new PageTransitionEvent("pageshow", { persisted: false }));
        expect(screen.getByText("unlocked")).toBeInTheDocument();
        fireEvent(window, new PageTransitionEvent("pageshow", { persisted: true }));
        break;
      }
    }
    expect(screen.getByText("locked")).toBeInTheDocument();
    session.cacheClean();
    await expect(session.api().GET("/v1/system")).rejects.toMatchObject({ name: "AbortError" });
    expect(fetcher).toHaveBeenCalledOnce();
  },
);

it("clears the unlocked cache when a background request receives an unauthorized response", async () => {
  const fetcher = mockServer();
  const session = mountSession();
  await unlockAndPrime();
  fetcher.mockResolvedValueOnce(new Response("private rejection", { status: 401 }));
  await act(async () => {
    await expect(session.api().GET("/v1/system")).rejects.toMatchObject({ status: 401 });
    session.cacheClean();
  });
  expect(screen.getByText("denied")).toBeInTheDocument();
});

it("does not restore an unlock whose verification finishes after pagehide", async () => {
  let finish: (response: Response) => void = () => {
    throw new Error("Fetch did not start");
  };
  const pending = new Promise<Response>((resolve) => {
    finish = resolve;
  });
  const fetcher = vi.fn(() => pending);
  vi.stubGlobal("fetch", fetcher);
  mountSession();
  fireEvent.click(screen.getByRole("button", { name: "Unlock" }));
  expect(screen.getByText("verifying")).toBeInTheDocument();
  fireEvent(window, new Event("pagehide"));
  await act(async () => {
    finish(Response.json({ deployment_id: "d1", api_version: "v1", capabilities: [] }));
    await pending;
  });
  expect(screen.getByText("locked")).toBeInTheDocument();
});
