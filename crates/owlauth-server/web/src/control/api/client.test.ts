import { ControlRequestError, controlErrorKey } from "./errors";
import { vi } from "vitest";

import {
  createControlClient,
  IdempotencyAttempt,
  read,
  OneTimeAttempt,
  sessionCapabilities,
} from "./client";

const system = {
  auth_url: "https://auth.example.test",
  deployment_id: "deployment-1",
  api_version: "v1",
  capabilities: ["projects", "users"],
};

beforeEach(() => {
  const meta = document.createElement("meta");
  meta.name = "owlauth-control-base";
  meta.content = "/control/";
  document.head.append(meta);
});
afterEach(() => document.querySelector('meta[name="owlauth-control-base"]')?.remove());

it("verifies using only a same-origin, non-redirecting request and preserves the full capability envelope", async () => {
  const fetcher = vi.fn((request: Request) => {
    expect(request.url).toBe(`${window.location.origin}/control/v1/system`);
    expect(request.headers.get("Authorization")).toBeNull();
    expect(request.headers.get("X-OwlAuth-Console")).toBe("1");
    expect(request.mode).toBe("cors");
    expect(request.credentials).toBe("same-origin");
    expect(request.redirect).toBe("error");
    expect(request.cache).toBe("no-store");
    return Promise.resolve(Response.json(system));
  });
  const session = createControlClient({ fetcher });
  expect(await read(session.api.GET("/v1/system"))).toEqual(system);
  await expect(
    session.api.GET("/v1/system", { baseUrl: "https://different.invalid/control/" }),
  ).rejects.toThrow("outside");
  await expect(
    session.api.GET("/v1/system", { baseUrl: `${window.location.origin}/outside/` }),
  ).rejects.toThrow("outside");
  expect(fetcher).toHaveBeenCalledOnce();
});

it("intercepts a 401 before returning it even without the result helper, and revokes the API handle", async () => {
  const onUnauthorized = vi.fn();
  const fetcher = vi.fn((request: Request) => {
    expect(request.signal.aborted).toBe(false);
    return Promise.resolve(new Response("private rejection text", { status: 401 }));
  });
  const session = createControlClient({ fetcher, onUnauthorized });
  await expect(session.api.GET("/v1/system")).rejects.toMatchObject({
    status: 401,
    name: "ControlRequestError",
  });
  expect(onUnauthorized).toHaveBeenCalledOnce();
  await expect(session.api.GET("/v1/system")).rejects.toMatchObject({ name: "AbortError" });
  expect(fetcher).toHaveBeenCalledOnce();
});

it("keeps probes anonymous and hides malformed error bodies and server-supplied details", async () => {
  const fetcher = vi.fn((request: Request) => {
    if (request.url.endsWith("/health")) {
      expect(request.headers.has("Authorization")).toBe(false);
      return Promise.resolve(Response.json({ status: "ok" }));
    }
    return Promise.resolve(new Response("secret-shaped raw rejection", { status: 422 }));
  });
  const { api } = createControlClient({ fetcher });
  await expect(
    read(api.GET("/health", { headers: { Authorization: "should-not-be-sent" } })),
  ).resolves.toEqual({ status: "ok" });
  await expect(read(api.GET("/v1/system"))).rejects.toMatchObject({
    status: 422,
    message: "Control request failed",
  });
});

it("sends a reusable attempt key and describes a one-time conflict without promising a replay", async () => {
  const attempt = new IdempotencyAttempt();
  expect(attempt.headers["Idempotency-Key"]).not.toBe(
    new IdempotencyAttempt().headers["Idempotency-Key"],
  );
  const seen: (string | null)[] = [];
  const fetcher = vi.fn((request: Request) => {
    seen.push(request.headers.get("Idempotency-Key"));
    return Promise.resolve(
      Response.json({ code: "conflict", detail: "private detail" }, { status: 409 }),
    );
  });
  const { api } = createControlClient({ fetcher });
  const oneTime = new OneTimeAttempt();
  const submit = (name: string) =>
    oneTime.run({ name }, (headers) =>
      api.POST("/v1/projects/{project_id}/server-keys", {
        params: { path: { project_id: "p1" } },
        headers,
        body: { name },
      }),
    );
  await expect(submit("job")).rejects.toMatchObject({
    status: 409,
    code: "idempotency_not_replayable",
  });
  await expect(submit("changed")).rejects.toMatchObject({
    status: 409,
    code: "one_time_inputs_changed",
  });
  expect(fetcher).toHaveBeenCalledOnce();
  await expect(submit("job")).rejects.toMatchObject({
    status: 409,
    code: "idempotency_not_replayable",
  });
  expect(seen[0]).toMatch(/^console_/u);
  expect(seen[0]).toBe(seen[1]);
});

it("denies an unrecognized system envelope with no diagnostic metadata", async () => {
  await expect(
    sessionCapabilities(Response.json({ ...system, capabilities: [42] })),
  ).rejects.toThrow("Invalid Control system response");
});

it("maps public codes and HTTP fallbacks without rendering untrusted problem details", () => {
  expect(controlErrorKey(new ControlRequestError(409, { code: "one_time_inputs_changed" }))).toBe(
    "oneTimeInputsChanged",
  );
  expect(
    controlErrorKey(new ControlRequestError(422, { code: "bad shape", detail: "secret" })),
  ).toBe("requestRejected");
  expect(controlErrorKey(new ControlRequestError(429, { code: "future_code" }))).toBe(
    "tooManyRequests",
  );
  expect(controlErrorKey(new TypeError("secret"))).toBe("requestConnectivity");
});
