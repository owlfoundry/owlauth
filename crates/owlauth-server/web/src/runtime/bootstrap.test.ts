import { afterEach, describe, expect, test, vi } from "vitest";

import { consumeBootstrap, defaultPresentation } from "./bootstrap";
import { safeNavigationUrl } from "./client";

const id = "849a1f6b-77a5-41c3-9ab3-2dd26364f655";
const token = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";
const expiresAt = "2027-01-01T00:00:00Z";
const identity = {
  project_public_id: "prj_test",
  project_name: "Test project",
  csrf: "csrf",
  presentation: defaultPresentation,
};
const provider = { key: "github", display_name: "GitHub", kind: "github", extra: 12 };
const interaction = {
  ...identity,
  application_id: "app_test",
  application_name: "Example app",
  interaction_id: id,
  providers: [provider],
  email_proof_modes: ["otp", "magic_link"],
  session_reuse_available: true,
  expires_at: expiresAt,
  status: "started",
};

function meta(name: string, content: string) {
  const tag = document.createElement("meta");
  tag.name = name;
  tag.content = content;
  document.head.append(tag);
  return tag;
}

function bootstrapMeta(flow: string, payload: unknown) {
  return [
    meta("owlauth-runtime-flow", flow),
    meta("owlauth-runtime-bootstrap", JSON.stringify(payload)),
  ];
}

afterEach(() => {
  vi.restoreAllMocks();
  document.head.querySelectorAll('meta[name^="owlauth-runtime-"]').forEach((tag) => {
    tag.remove();
  });
  window.history.replaceState(null, "", "/");
});

test("consumes both metas immediately, accepts added keys, and leaves the configured base alone", () => {
  const base = meta("owlauth-runtime-base", "/auth-plane/");
  const tags = bootstrapMeta("interaction", { ...interaction, future_field: { version: 2 } });
  expect(consumeBootstrap()).toMatchObject({ flow: "interaction", data: interaction });
  for (const tag of tags) expect(tag.isConnected).toBe(false);
  expect(base.isConnected).toBe(true);
  expect(consumeBootstrap()).toEqual({ flow: null });
});

test.each(["invalid", "unavailable"] as const)(
  "error bootstrap removes callback credentials and preserves only a supported language (%s)",
  (code) => {
    const state = { from: "app" };
    meta("owlauth-runtime-base", "/deployment/");
    window.history.replaceState(
      state,
      "",
      `/deployment/projects/prj_test/auth/callback/github?code=private-code&state=private-state&error_description=private&lang=fr-FR#${token}`,
    );
    const tags = bootstrapMeta("error", {
      code,
      project_name: "Private",
      transferToken: token,
      ui_locale: "ar",
    });
    expect(consumeBootstrap()).toEqual({ flow: "error", code, presentation: defaultPresentation });
    expect(window.location.hash).toBe("");
    expect(window.location.pathname).toBe("/deployment/auth/");
    expect(window.location.search).toBe("?lang=fr");
    expect(window.history.state).toEqual(state);
    for (const tag of tags) expect(tag.isConnected).toBe(false);
  },
);

test("keeps typed project presentation on a hosted error", () => {
  const presentation = {
    ...defaultPresentation,
    accent_theme: "amber",
    surface_style: "plain",
    show_powered_by: false,
  };
  bootstrapMeta("error", { code: "invalid", presentation, project_name: "Private" });
  expect(consumeBootstrap()).toEqual({ flow: "error", code: "invalid", presentation });
});

test("only a validated ended-login payload retains its original locale", () => {
  bootstrapMeta("error", { code: "ended", ui_locale: "ja", state: "private" });
  expect(consumeBootstrap()).toEqual({
    flow: "error",
    code: "ended",
    ui_locale: "ja",
    presentation: defaultPresentation,
  });
});

test("an unrecognized hosted error still removes the proof URL and unsupported locale", () => {
  window.history.replaceState(null, "", `/auth/email/confirm/${id}?lang=unsupported#${token}`);
  bootstrapMeta("error", { code: "private-upstream" });
  expect(consumeBootstrap()).toEqual({ flow: "invalid" });
  expect(`${window.location.pathname}${window.location.search}${window.location.hash}`).toBe(
    "/auth/",
  );
});

test.each([
  ["browser-logout", { ...identity, preparation_id: id, expires_at: expiresAt }],
  [
    "identity-mutation",
    {
      ...identity,
      intent_id: id,
      kind: "unlink",
      status: "pending",
      expires_at: expiresAt,
      providers: [],
      email_proof_modes: [],
      slots: [{ id, purpose: "existing_identity", verified: false }],
    },
  ],
])("consumes the %s server-authored DTO", (flow, payload) => {
  bootstrapMeta(flow, payload);
  expect(consumeBootstrap()).toMatchObject({ flow, data: payload });
});

test.each([false, true])(
  "dissociates magic transfer proof from the DOM and history (mutation=%p)",
  (mutation) => {
    const flow = mutation ? "identity-mutation-magic" : "email-magic";
    const current = `/runtime/auth/email/confirm/${id}?view=example`;
    const historyState = { preserved: true };
    window.history.replaceState(historyState, "", `${current}#${token}`);
    const replace = vi.spyOn(window.history, "replaceState");
    const tags = bootstrapMeta(flow, {
      ...identity,
      mutation,
      action: "/v1/example",
      challenge_id: id,
      after: mutation ? `/auth/identity-mutations/${id}` : null,
      ignored: "future",
    });
    expect(consumeBootstrap()).toMatchObject({ flow, data: { mutation, transferToken: token } });
    expect(window.location.hash).toBe("");
    expect(replace).toHaveBeenCalledExactlyOnceWith(historyState, "", current);
    for (const tag of tags) expect(tag.isConnected).toBe(false);
  },
);

test("clears the proof before validating even when magic bootstrap JSON is malformed", () => {
  window.history.replaceState(null, "", `/auth/email/confirm/${id}#${token}`);
  const flow = meta("owlauth-runtime-flow", "email-magic");
  const data = meta("owlauth-runtime-bootstrap", "{");
  expect(consumeBootstrap()).toEqual({ flow: "invalid" });
  expect(window.location.hash).toBe("");
  expect(flow.isConnected).toBe(false);
  expect(data.isConnected).toBe(false);
});

test("clears malformed fragments without submitting them as transfer tokens", () => {
  window.history.replaceState(null, "", `/auth/email/confirm/${id}#proof=${token}`);
  bootstrapMeta("email-magic", {
    ...identity,
    mutation: false,
    action: "/v1/example",
    challenge_id: id,
    after: null,
  });
  expect(consumeBootstrap()).toMatchObject({ flow: "email-magic", data: { transferToken: null } });
  expect(window.location.hash).toBe("");
});

test.each([
  undefined,
  null,
  { kind: "provider", provider_key: "github" },
  { kind: "email", email_mode: "magic_link", provider_key: null },
])("accepts an absent or well-formed last sign-in hint (%j)", (last_used_method) => {
  bootstrapMeta("interaction", { ...interaction, last_used_method });
  expect(consumeBootstrap()).toMatchObject({ flow: "interaction" });
});

test.each([
  { last_used_method: { kind: "provider", provider_key: "" } },
  { last_used_method: { kind: "provider", provider_key: "a".repeat(65) } },
  { last_used_method: { kind: "provider", provider_key: "personal@example.com" } },
  { last_used_method: { kind: "provider", provider_key: "github", email_mode: "otp" } },
  { last_used_method: { kind: "email", email_mode: "password" } },
  { last_used_method: { kind: "unknown" } },
  { providers: [{ ...provider, kind: "unreviewed" }] },
  { project_name: "x".repeat(513) },
  { project_public_id: "prj/../test" },
  { interaction_id: `${id}.opaque-handle` },
  { session_reuse_available: "true" },
  { expires_at: "not a timestamp" },
  { status: null },
  { csrf: undefined },
])("rejects unbounded or malformed DTO fields (%j)", (change) => {
  bootstrapMeta("interaction", { ...interaction, ...change });
  expect(consumeBootstrap()).toEqual({ flow: "invalid" });
});

describe("safeNavigationUrl", () => {
  test.each([
    "https://application.example/callback?state=xyz",
    "http://localhost:5331/callback",
    "http://127.0.0.1:5331/callback",
    "http://[::1]:5331/callback",
  ])("accepts HTTPS or loopback HTTP: %s", (destination) => {
    expect(safeNavigationUrl(destination)?.href).toBe(destination);
  });

  test("accepts an application handoff after percent-encoding expands the URI and state", () => {
    const prefix = "https://application.example/";
    const path = "é".repeat(Math.floor((2048 - prefix.length) / 2));
    const state = "🔑".repeat(256);
    const handoff = new URL(prefix + path);
    handoff.searchParams.append("handoff_code", "fixture-code");
    handoff.searchParams.append("state", state);

    expect(handoff.href.length).toBeGreaterThan(8192);
    expect(safeNavigationUrl(handoff.href)).toBeNull();
    expect(safeNavigationUrl(handoff.href, { applicationReturn: true })?.href).toBe(handoff.href);
  });

  test.each([
    "",
    "https://example.test/" + "a".repeat(10 * 1024),
    "http://application.example/callback",
    "http://localhost.example/callback",
    "http://127.0.0.2/callback",
    "https://user:secret@example.test/callback",
    "https://@example.test/",
    "https://example.test/#proof",
    "https://example.test/#",
    "https:///example.test/",
    "https://example.test\\path",
    " https://example.test/",
    "https://example.test/\n",
    "javascript:alert(1)",
    "data:text/plain,test",
    "blob:https://example.test/1",
    "file:///tmp/file",
    "about:blank",
    "//example.test/",
    "/callback",
    "native:/callback",
    "com.example.app://userinfo@host/callback",
    "com.example.app:///callback",
  ])("refuses invalid or out-of-policy destination: %s", (destination) => {
    expect(safeNavigationUrl(destination, { applicationReturn: true })).toBeNull();
  });

  test("opts into hostless reverse-DNS custom schemes only for final application redirects", () => {
    const destination = "com.example.app:/callback?state=xyz";
    expect(safeNavigationUrl(destination)).toBeNull();
    expect(safeNavigationUrl(destination, { applicationReturn: true })?.href).toBe(destination);
  });
});
