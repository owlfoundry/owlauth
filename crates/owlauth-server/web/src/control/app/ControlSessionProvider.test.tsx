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

const system = {
  deployment_id: "d1",
  api_version: "v1",
  auth_url: "https://auth.example.test",
  capabilities: ["projects"],
};

it("probes an existing browser session without unlocking or retaining an operator key", async () => {
  const fetcher = vi.fn((request: Request) => {
    expect(new URL(request.url).pathname).toBe("/control/v1/system");
    expect(request.headers.get("X-OwlAuth-Console")).toBe("1");
    expect(request.headers.has("Authorization")).toBe(false);
    expect(request.credentials).toBe("same-origin");
    return Promise.resolve(Response.json(system));
  });
  vi.stubGlobal("fetch", fetcher);
  mountSession();
  expect(await screen.findByText("unlocked")).toBeInTheDocument();
  fireEvent(window, new Event("pagehide"));
  expect(screen.getByText("unlocked")).toBeInTheDocument();
  expect(fetcher).toHaveBeenCalledOnce();
});

it("exchanges an operator key, clears query state on lock, and requests cookie deletion", async () => {
  const fetcher = vi.fn(async (request: Request) => {
    const path = new URL(request.url).pathname;
    if (request.method === "GET") return new Response(null, { status: 401 });
    expect(path).toBe("/control/console/session");
    expect(request.headers.get("X-OwlAuth-Console")).toBe("1");
    expect(request.headers.has("Authorization")).toBe(false);
    if (request.method === "DELETE") return new Response(null, { status: 204 });
    expect(await request.json()).toEqual({ operator_key: "operator-test" });
    return Response.json(system);
  });
  vi.stubGlobal("fetch", fetcher);
  const session = mountSession();
  expect(await screen.findByText("locked")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Unlock" }));
  fireEvent.click(await screen.findByRole("button", { name: "Prime cache" }));
  fireEvent.click(screen.getByRole("button", { name: "Lock" }));
  session.cacheClean();
  expect(await screen.findByText("locked")).toBeInTheDocument();
  await expect(session.api().GET("/v1/system")).rejects.toMatchObject({ name: "AbortError" });
  expect(fetcher.mock.calls.map(([request]) => request.method)).toEqual(["GET", "POST", "DELETE"]);
});

it("clears the unlocked cache when a background request receives an unauthorized response", async () => {
  const fetcher = vi.fn(() => Promise.resolve(Response.json(system)));
  vi.stubGlobal("fetch", fetcher);
  const session = mountSession();
  fireEvent.click(await screen.findByRole("button", { name: "Prime cache" }));
  fetcher.mockResolvedValueOnce(new Response("private rejection", { status: 401 }));
  await act(async () => {
    await expect(session.api().GET("/v1/system")).rejects.toMatchObject({ status: 401 });
    session.cacheClean();
  });
  expect(await screen.findByText("locked")).toBeInTheDocument();
});
