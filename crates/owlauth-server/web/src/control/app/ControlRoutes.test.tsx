import { focusManager } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { StrictMode } from "react";
import { createMemoryRouter, RouterProvider } from "react-router";
import { vi } from "vitest";

import type { Schema } from "../api/client";
import { initializeConsoleLocale } from "../i18n/locale";
import { ControlRoot } from "./ControlRoot";
import { controlRoutes } from "./router";

const time = "2026-01-01T12:00:00Z";
const consolePath = "/control/console";
const system: Schema<"SystemCapabilities"> = {
  auth_url: "https://auth.example.test",
  deployment_id: "deployment-test",
  api_version: "v1",
  capabilities: [
    "projects",
    "applications",
    "providers",
    "email",
    "users",
    "identity_mutation",
    "server_keys",
    "signing_keys",
  ],
};
const project = {
  id: "p1",
  public_id: "public-p1",
  name: "Primary",
  status: "active",
  revision: 1,
  created_at: time,
  updated_at: time,
} satisfies Schema<"Project">;
const apiProject = "/control/v1/projects/p1";
const appPath = "/projects/p1/applications/a1";

beforeEach(() => {
  window.localStorage.clear();
  window.history.replaceState(null, "", "/");
  const meta = document.createElement("meta");
  meta.name = "owlauth-control-base";
  meta.content = "/control/";
  document.head.append(meta);
  for (const [name, value] of Object.entries({
    showModal(this: HTMLDialogElement) {
      this.open = true;
    },
    close(this: HTMLDialogElement) {
      this.open = false;
    },
  })) {
    Object.defineProperty(HTMLDialogElement.prototype, name, { configurable: true, value });
  }
});
afterEach(() => {
  cleanup();
  focusManager.setFocused(undefined);
  document.querySelector('meta[name="owlauth-control-base"]')?.remove();
  Reflect.deleteProperty(navigator, "clipboard");
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

type Handle = (request: Request, url: URL) => Response | Promise<Response | undefined> | undefined;
function mount(path: string, handle: Handle) {
  const fetcher = vi.fn(async (request: Request) => {
    const url = new URL(request.url);
    const response = await handle(request, url);
    if (response !== undefined) return response;
    if (request.method === "GET") {
      switch (url.pathname) {
        case "/control/v1/system":
          return new Response(null, { status: 401 });
        case "/control/v1/projects":
          return Response.json({ items: [project] });
        case apiProject:
          return Response.json(project);
        case "/control/v1/projects/p4":
          return Response.json({ ...project, id: "p4", name: "New project" });
      }
      if (url.pathname.endsWith("/overview")) {
        const id = url.pathname.split("/").at(-2);
        return Response.json({
          project: { ...project, id, name: id === "p1" ? project.name : "New project" },
          application_count: 1,
          provider_count: 1,
          user_count: 0,
        });
      }
    }
    if (request.method === "POST" && url.pathname === "/control/console/session")
      return Response.json(system);
    throw new Error(`Unexpected ${request.method} ${url.pathname}`);
  });
  vi.stubGlobal("fetch", fetcher);
  const router = createMemoryRouter(controlRoutes, {
    basename: consolePath,
    initialEntries: [`${consolePath}${path}`],
  });
  render(
    <StrictMode>
      <ControlRoot initialLocale={initializeConsoleLocale()}>
        <RouterProvider router={router} />
      </ControlRoot>
    </StrictMode>,
  );
  return { router, fetcher };
}
async function submitKey(key = "operator-test") {
  const input = await screen.findByLabelText("Operator API key");
  await waitFor(() => {
    expect(input).toHaveFocus();
  });
  expect(input).toHaveAttribute("type", "password");
  fireEvent.change(input, { target: { value: key } });
  fireEvent.click(screen.getByRole("button", { name: "Unlock console" }));
}

it("fails closed at the focused entry and reveals neither server details nor private route data", async () => {
  const { fetcher } = mount("/projects/p1/security/server-keys", () =>
    Response.json({ detail: "private diagnostic" }, { status: 401 }),
  );
  await submitKey("bad-key");
  expect(await screen.findByRole("alert")).toHaveTextContent("The operator key is invalid.");
  expect(document.body).not.toHaveTextContent(/private diagnostic|bad-key|deployment-test/u);
  expect(screen.getByLabelText("Operator API key")).toHaveFocus();
  expect(screen.getByLabelText("Operator API key")).toHaveValue("");
  expect(fetcher.mock.calls.filter(([request]) => request.method === "POST")).toHaveLength(1);
});

it("filters project rows, never links deleting projects, and creates into the project workspace", async () => {
  const { router } = mount("/", async (request, url) => {
    if (url.pathname !== "/control/v1/projects") return;
    if (request.method === "POST") {
      expect(request.headers.get("Idempotency-Key")).toMatch(/^console_/u);
      expect(await request.json()).toEqual({ name: "New project", belongs_to: "Platform" });
      return Response.json({ ...project, id: "p4", name: "New project" }, { status: 201 });
    }
    return Response.json({
      items: [
        project,
        { ...project, id: "p2", name: "Disabled project", status: "disabled" },
        { ...project, id: "p3", name: "Deleting project", status: "deleting" },
      ],
    });
  });
  await submitKey();
  expect(await screen.findByRole("link", { name: "Primary" })).toBeInTheDocument();
  expect(screen.queryByRole("link", { name: "Disabled project" })).not.toBeInTheDocument();
  expect(screen.getByText("Deleting project")).toBeInTheDocument();
  expect(screen.queryByRole("link", { name: "Deleting project" })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("checkbox", { name: "Show inactive" }));
  expect(screen.getByRole("link", { name: "Disabled project" })).toBeInTheDocument();
  fireEvent.change(screen.getByRole("searchbox"), { target: { value: "disabled" } });
  expect(screen.queryByRole("link", { name: "Primary" })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Create Project" }));
  const dialog = within(screen.getByRole("dialog", { name: "Create Project" }));
  fireEvent.change(dialog.getByRole("textbox", { name: "Name" }), {
    target: { value: "New project" },
  });
  fireEvent.change(dialog.getByRole("textbox", { name: /Belongs to/u }), {
    target: { value: "Platform" },
  });
  fireEvent.click(dialog.getByRole("button", { name: "Create Project" }));
  expect(await screen.findByRole("heading", { name: "New project" })).toBeInTheDocument();
  expect(router.state.location.pathname).toBe(`${consolePath}/projects/p4`);
  await waitFor(() => {
    expect(screen.getByRole("combobox", { name: "Switch project" })).toHaveTextContent(
      "New project",
    );
  });
});

it("previews the Google callback before saving and connects the new provider to an application", async () => {
  let assigned = false;
  let saved = false;
  const provider = {
    id: "google-id",
    key: "workspace",
    kind: "oidc",
    brand: "google",
    display_name: "Google",
    issuer: "https://accounts.google.com",
    client_id: "test-client",
    scopes: ["openid", "email", "profile"],
    status: "active",
    revision: 1,
    callback_uri: `${system.auth_url}/projects/${project.public_id}/auth/callback/workspace`,
  };
  mount("/projects/p1/authentication/providers", async (request, url) => {
    if (url.pathname === `${apiProject}/providers`) {
      if (request.method === "POST") {
        expect(await request.json()).toMatchObject({
          kind: "oidc",
          issuer: "https://accounts.google.com",
          key: "workspace",
          client_id: "test-client",
        });
        saved = true;
        return Response.json(provider, { status: 201 });
      }
      return Response.json({ items: saved ? [provider] : [] });
    }
    if (url.pathname === `${apiProject}/applications`)
      return Response.json({ items: [{ id: "a1", name: "Portal" }] });
    if (url.pathname === `${apiProject}/providers/google-id/applications`)
      return Response.json({
        items: assigned ? [{ provider_id: "google-id", application_id: "a1" }] : [],
      });
    if (url.pathname === `${apiProject}/applications/a1/providers/google-id`) {
      assigned = true;
      return new Response(null, { status: 204 });
    }
    return undefined;
  });
  await submitKey();
  fireEvent.click(await screen.findByRole("button", { name: "Google" }));
  const dialog = within(screen.getByRole("dialog", { name: "1. Set up Google" }));
  expect(
    await dialog.findByText(
      `${system.auth_url}/projects/${project.public_id}/auth/callback/google`,
    ),
  ).toBeVisible();
  const guide = dialog.getByRole("link", { name: "Read the setup guide" });
  expect(guide.getAttribute("href")).toMatch(/\/guide\/providers#google$/u);
  expect(guide).toHaveAttribute("rel", "noopener noreferrer");
  fireEvent.click(dialog.getByText("Advanced settings"));
  fireEvent.change(dialog.getByLabelText("Provider key"), { target: { value: "workspace" } });
  expect(dialog.getByText(provider.callback_uri)).toBeVisible();
  fireEvent.change(dialog.getByLabelText("Client ID"), { target: { value: "test-client" } });
  fireEvent.change(dialog.getByLabelText("Client secret"), { target: { value: "test-secret" } });
  fireEvent.click(dialog.getByRole("button", { name: "Save provider" }));
  const connect = within(await screen.findByRole("dialog", { name: "Provider saved" }));
  const toggle = await connect.findByRole("switch", {
    name: "Offer this sign-in method in Portal",
  });
  expect(toggle).not.toBeChecked();
  fireEvent.click(toggle);
  await waitFor(() => {
    expect(toggle).toBeChecked();
  });
});

it.each([true, false])(
  "shows only non-default OIDC policy overrides (configured: %s)",
  async (overridden) => {
    const provider = {
      id: "enterprise-id",
      key: "enterprise",
      kind: "oidc",
      display_name: "Enterprise login",
      issuer: "https://issuer.example/tenant",
      client_id: "test-client",
      scopes: ["openid"],
      status: "active",
      revision: 1,
      callback_uri: `${system.auth_url}/projects/${project.public_id}/auth/callback/enterprise`,
      pkce_metadata_policy: overridden ? "operator_verified_s256" : "require_s256_metadata",
      token_endpoint_auth_method: overridden ? "client_secret_basic" : "auto",
    } satisfies Schema<"Provider">;
    mount("/projects/p1/authentication/providers", (_request, url) => {
      switch (url.pathname) {
        case `${apiProject}/providers`:
          return Response.json({ items: [provider] });
        case `${apiProject}/providers/enterprise-id`:
          return Response.json(provider);
        case `${apiProject}/applications`:
        case `${apiProject}/providers/enterprise-id/applications`:
          return Response.json({ items: [] });
      }
      return undefined;
    });
    await submitKey();
    fireEvent.click(await screen.findByText("Enterprise login"));
    expect(await screen.findByText(provider.callback_uri)).toBeVisible();
    if (overridden) {
      expect(screen.getByText("PKCE (S256)")).toBeVisible();
      expect(screen.getByText("Allow omitted metadata; I verified S256")).toBeVisible();
      expect(screen.getByText("Token endpoint client authentication")).toBeVisible();
      expect(screen.getByText("client_secret_basic")).toBeVisible();
    } else {
      expect(screen.queryByText("PKCE (S256)")).not.toBeInTheDocument();
      expect(screen.queryByText("Token endpoint client authentication")).not.toBeInTheDocument();
    }
  },
);

it("creates a Lark app with the regional origin, callback and optional tenant lock", async () => {
  const issuer = "https://open.larksuite.com";
  const callback = `${system.auth_url}/projects/${project.public_id}/auth/callback/lark`;
  const clipboard = vi.fn(() => Promise.resolve());
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    value: { writeText: clipboard },
  });
  const provider = {
    id: "lark-id",
    key: "lark",
    kind: "feishu",
    brand: "lark",
    display_name: "Lark",
    issuer,
    client_id: "lark-app",
    scopes: [],
    status: "active",
    revision: 1,
    callback_uri: callback,
    expected_tenant_key: "our-tenant",
  } satisfies Schema<"Provider">;
  mount("/projects/p1/authentication/providers", async (request, url) => {
    if (url.pathname === `${apiProject}/providers/preflight`) {
      expect(await request.json()).toEqual({
        issuer,
        kind: "feishu",
        expected_tenant_key: "our-tenant",
      });
      return Response.json({ issuer, allowed: true });
    }
    if (url.pathname === `${apiProject}/providers`) {
      if (request.method === "POST") {
        expect(await request.json()).toEqual({
          issuer,
          kind: "feishu",
          key: "lark",
          display_name: "Lark",
          scopes: [],
          client_id: "lark-app",
          client_secret: "fixture-secret",
          expected_tenant_key: "our-tenant",
        });
        return Response.json(provider, { status: 201 });
      }
      return Response.json({ items: [] });
    }
    if (
      url.pathname === `${apiProject}/applications` ||
      url.pathname === `${apiProject}/providers/lark-id/applications`
    )
      return Response.json({ items: [] });
    return undefined;
  });
  await submitKey();
  fireEvent.click(await screen.findByRole("button", { name: "Feishu / Lark" }));
  const dialog = within(screen.getByRole("dialog", { name: "1. Set up Feishu / Lark" }));
  const platform = dialog.getByRole("combobox", { name: "Platform" });
  fireEvent.keyDown(platform, { key: "ArrowDown" });
  fireEvent.keyDown(platform, { key: "End" });
  fireEvent.keyDown(platform, { key: "Enter" });
  expect(await dialog.findByText(callback)).toBeVisible();
  expect(dialog.getByText("Add this URI under Security Settings → Redirect URLs.")).toBeVisible();
  fireEvent.click(dialog.getByRole("button", { name: "Copy Feishu / Lark callback URI" }));
  expect(await dialog.findByText("Copied to clipboard.")).toBeInTheDocument();
  expect(clipboard).toHaveBeenCalledWith(callback);
  expect(dialog.getByRole("link", { name: "Read the setup guide" })).toHaveAttribute(
    "href",
    expect.stringMatching(/#feishu-lark$/u),
  );
  fireEvent.change(dialog.getByLabelText("App ID"), { target: { value: "lark-app" } });
  fireEvent.change(dialog.getByLabelText("App Secret"), { target: { value: "fixture-secret" } });
  fireEvent.click(dialog.getByText("Advanced settings"));
  const scopes = dialog.getByRole("textbox", { name: "Scopes" });
  expect(scopes).toHaveValue("");
  expect(scopes).toHaveAccessibleDescription(
    "Leave blank for basic sign-in. Only add scopes already granted to the upstream app (one per line or space-separated).",
  );
  fireEvent.change(dialog.getByLabelText("Expected tenant key"), {
    target: { value: "our-tenant" },
  });
  fireEvent.click(dialog.getByRole("button", { name: "Test endpoints and outbound access" }));
  await waitFor(() => {
    expect(
      dialog.getByRole("button", { name: "Test endpoints and outbound access" }),
    ).not.toBeDisabled();
  });
  fireEvent.click(dialog.getByRole("button", { name: "Save provider" }));
  expect(await screen.findByRole("dialog", { name: "Provider saved" })).toBeInTheDocument();
});

it.each([
  { platform: "Feishu", domain: "open.feishu.cn", tenant: "our-tenant" },
  { platform: "Lark", domain: "open.larksuite.com", tenant: null },
])(
  "shows $platform tenant isolation and keeps its platform read-only in Edit",
  async ({ platform, domain, tenant }) => {
    const provider = {
      id: "suite-id",
      key: platform.toLowerCase(),
      kind: "feishu",
      brand: platform.toLowerCase(),
      display_name: `${platform} login`,
      issuer: `https://${domain}`,
      client_id: "suite-app",
      scopes: [],
      status: "active",
      revision: 1,
      callback_uri: `${system.auth_url}/projects/${project.public_id}/auth/callback/${platform.toLowerCase()}`,
      expected_tenant_key: tenant,
    } satisfies Schema<"Provider">;
    mount("/projects/p1/authentication/providers", async (request, url) => {
      switch (url.pathname) {
        case `${apiProject}/providers`:
          return Response.json({ items: [provider] });
        case `${apiProject}/providers/suite-id`:
          return Response.json(provider);
        case `${apiProject}/applications`:
        case `${apiProject}/providers/suite-id/applications`:
          return Response.json({ items: [] });
        case `${apiProject}/providers/preflight`:
          expect(await request.json()).toEqual({
            kind: "feishu",
            issuer: provider.issuer,
            ...(tenant === null ? {} : { expected_tenant_key: tenant }),
          });
          return Response.json({ issuer: provider.issuer, allowed: true });
      }
      return undefined;
    });
    await submitKey();
    fireEvent.click(await screen.findByText(provider.display_name));
    expect(await screen.findByText("Expected tenant key")).toBeVisible();
    expect(screen.getByText(tenant ?? "Any authorized tenant")).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Edit or test endpoints" }));
    const dialog = within(screen.getByRole("dialog", { name: "Edit provider" }));
    const region = dialog.getByRole("textbox", { name: "Platform" });
    expect(region).toHaveValue(`${platform} (${domain})`);
    expect(region).toHaveAttribute("readonly");
    expect(dialog.queryByLabelText("Issuer URL")).not.toBeInTheDocument();
    fireEvent.click(dialog.getByRole("button", { name: "Test discovery and outbound access" }));
    expect(await dialog.findByText("Preflight checks passed.")).toBeVisible();
  },
);

it("reads actual provider and email assignments, then writes and refetches each change", async () => {
  const app = {
    id: "a1",
    project_id: "p1",
    public_id: "application-a1",
    name: "Portal",
    status: "active",
    created_at: time,
    publishable_keys: [],
    configuration: { revision: 1, allowed_origins: [], projection_fields: [], redirect_uris: [] },
  } satisfies Schema<"Application">;
  const provider = {
    id: "google",
    kind: "oidc",
    display_name: "Google",
    status: "active",
    callback_uri: "https://runtime.invalid/callback",
    client_id: "public",
    issuer: "https://accounts.invalid",
    revision: 1,
    key: "google",
    scopes: [],
  } satisfies Schema<"Provider">;
  let assigned = true;
  let revision = app.configuration.revision;
  const readRevisions: number[] = [];
  let email = { enabled: false, revision: 4 };
  const writes: string[] = [];
  const apiApplication = `${apiProject}/applications/${app.id}`;
  const { router } = mount(`${appPath}?tab=authentication`, async (request, url) => {
    switch (url.pathname) {
      case apiApplication:
        readRevisions.push(revision);
        return Response.json({ ...app, configuration: { ...app.configuration, revision } });
      case `${apiProject}/providers`:
        return Response.json({ items: [provider] });
      case `${apiApplication}/providers`:
        return Response.json({
          items: assigned ? [{ application_id: app.id, provider_id: provider.id }] : [],
        });
      case `${apiApplication}/providers/google`: {
        writes.push(request.method);
        assigned = request.method === "PUT";
        revision += 1;
        return assigned
          ? Response.json({ application_id: app.id, provider_id: provider.id })
          : new Response(null, { status: 204 });
      }
      case `${apiApplication}/email-assignment`: {
        if (request.method === "PUT") {
          expect(await request.json()).toEqual({ enabled: true, expected_revision: 4 });
          writes.push("EMAIL");
          email = { enabled: true, revision: 5 };
        }
        return Response.json(email);
      }
      default:
        return undefined;
    }
  });
  await submitKey();
  expect(await screen.findByRole("heading", { name: "Portal" })).toBeInTheDocument();
  const integration = within(screen.getByRole("region", { name: "Quick integration" }));
  expect(integration.getByText(system.auth_url, { exact: true })).toBeVisible();
  expect(integration.getByText(project.public_id)).toBeVisible();
  expect(integration.getByText(app.public_id)).toBeVisible();
  expect(screen.getByRole("link", { name: "Authentication" })).toHaveAttribute(
    "aria-current",
    "page",
  );
  const assign = await screen.findByRole("switch", { name: "Assign Google" });
  expect(assign).toBeChecked();
  fireEvent.click(assign);
  await waitFor(() => {
    expect(assign).not.toBeChecked();
    expect(readRevisions).toContain(2);
  });
  fireEvent.click(assign);
  await waitFor(() => {
    expect(assign).toBeChecked();
    expect(readRevisions).toContain(3);
  });
  const allowEmail = screen.getByRole("switch", { name: "Allow passwordless email" });
  expect(allowEmail).not.toBeChecked();
  fireEvent.click(allowEmail);
  await waitFor(() => {
    expect(allowEmail).toBeChecked();
  });
  expect(writes).toEqual(["DELETE", "PUT", "EMAIL"]);
  expect(router.state.location.search).toBe("?tab=authentication");
});

it("shows the effective session cap and requires reloading a stale policy before saving", async () => {
  const apiApplication = `${apiProject}/applications/a1`;
  let current: Schema<"ApplicationSessionPolicy"> = {
    idle_window_seconds: null,
    absolute_lifetime_seconds: null,
    project_lifetime_seconds: 86_400,
    unbounded: false,
    revision: 1,
  };
  const writes: unknown[] = [];
  const reads: number[] = [];
  const start = Date.now();
  let elapsed = 0;
  vi.spyOn(Date, "now").mockImplementation(() => start + elapsed);
  async function refocus(revision: number) {
    await act(async () => {
      focusManager.setFocused(false);
      elapsed += 16_000;
      focusManager.setFocused(true);
      await waitFor(() => {
        expect(reads).toContain(revision);
      });
    });
  }
  mount(`${appPath}?tab=sessions`, async (request, url) => {
    if (url.pathname === apiApplication) {
      return Response.json({
        id: "a1",
        project_id: "p1",
        public_id: "application-a1",
        name: "Portal",
        status: "active",
        publishable_keys: [],
      });
    }
    if (url.pathname !== `${apiApplication}/session-policy`) return undefined;
    if (request.method === "GET") {
      reads.push(current.revision);
      return Response.json(current);
    }
    writes.push(await request.json());
    if (writes.length === 1) return Response.json({ status: 409 }, { status: 409 });
    current = { ...current, unbounded: true, revision: 4 };
    return Response.json(current);
  });
  await submitKey();
  const enable = await screen.findByRole("switch", { name: "Renew sessions on activity" });
  expect(enable).not.toBeChecked();
  expect(
    screen.getByText(
      "Sessions last up to 1 day after sign-in and can end sooner when the browser session expires.",
    ),
  ).toBeVisible();
  fireEvent.click(enable);
  expect(screen.getByText(/These sessions cannot extend their deadline/u)).toBeVisible();
  const save = () => screen.getByRole("button", { name: "Save session policy" });
  const idle = () => screen.getByRole("spinbutton", { name: "Idle window (seconds)" });
  current = { ...current, idle_window_seconds: 7_200, revision: 2 };
  await refocus(2);
  expect(idle()).toHaveValue(604_800);
  fireEvent.click(save());
  const reload = await screen.findByRole("button", { name: "Reload current settings" });
  expect(writes).toEqual([
    {
      expected_revision: 1,
      idle_window_seconds: 604_800,
      absolute_lifetime_seconds: null,
      unbounded: false,
    },
  ]);
  expect(enable).toBeDisabled();
  current = { ...current, idle_window_seconds: 3_600, revision: 3 };
  await refocus(3);
  expect(reload).toBeVisible();
  expect(idle()).toHaveValue(604_800);
  fireEvent.click(reload);
  await waitFor(() => {
    expect(screen.getByRole("spinbutton", { name: "Idle window (seconds)" })).toHaveValue(3_600);
  });
  expect(
    screen.queryByText(/These sessions cannot extend their deadline/u),
  ).not.toBeInTheDocument();
  expect(save()).toBeDisabled();

  const limit = screen.getByRole("combobox", { name: "Total lifetime" });
  fireEvent.click(limit);
  fireEvent.click(screen.getByRole("option", { name: "Set a custom lifetime" }));
  fireEvent.change(screen.getByRole("spinbutton", { name: "Custom lifetime (seconds)" }), {
    target: { value: "60" },
  });
  expect(screen.getByText(/must be at least as long as the idle window/u)).toBeVisible();
  expect(save()).toBeDisabled();
  fireEvent.click(limit);
  fireEvent.click(screen.getByRole("option", { name: "No total lifetime limit" }));
  expect(screen.getByText(/While users stay active, no fixed deadline applies/u)).toBeVisible();
  expect(screen.getByText(/ends existing activity-renewable sessions/u)).toBeVisible();
  fireEvent.click(save());
  await waitFor(() => {
    expect(save()).toBeDisabled();
  });
  expect(writes[1]).toEqual({
    expected_revision: 3,
    idle_window_seconds: 3_600,
    absolute_lifetime_seconds: null,
    unbounded: true,
  });
});

it("validates enabled email locally and points a disabled project to Settings and SMTP", async () => {
  const policy = { enabled: false, otp_enabled: false, magic_link_enabled: false, revision: 4 };
  const save = vi.fn();
  mount("/projects/p1/authentication/email", (request, url) => {
    switch (url.pathname) {
      case "/control/v1/system":
        return undefined;
      case "/control/console/session":
        return Response.json({ ...system, capabilities: [...system.capabilities, "smtp"] });
      case apiProject:
        return Response.json({ ...project, status: "disabled" });
      case `${apiProject}/email-policy`:
        if (request.method === "PUT") save();
        return Response.json(policy);
      case `${apiProject}/smtp-configurations`:
      case "/control/v1/smtp-configurations":
        return Response.json({ items: [] });
      default:
        return undefined;
    }
  });
  await submitKey();
  const settings = await screen.findByRole("link", { name: "Project Settings" });
  expect(settings).toHaveAttribute("href", `${consolePath}/projects/p1/settings`);
  expect(screen.getByText(/This project is disabled/u)).toBeVisible();

  fireEvent.click(await screen.findByRole("switch", { name: "Enable passwordless email" }));
  expect(screen.getByText("Choose at least one verification method before saving.")).toBeVisible();
  expect(screen.getByRole("button", { name: "Save email policy" })).toBeDisabled();
  expect(save).not.toHaveBeenCalled();
  expect(await screen.findByText(/no active SMTP configuration is available/u)).toBeVisible();
  const emailPolicy = within(screen.getByRole("region", { name: "Project email policy" }));
  const projectSmtp = emailPolicy.getByRole("button", { name: "Project SMTP" });
  expect(emailPolicy.getByRole("link", { name: "Deployment SMTP" })).toHaveAttribute(
    "href",
    `${consolePath}/smtp`,
  );
  fireEvent.click(screen.getByRole("switch", { name: "Allow one-time codes" }));
  expect(screen.getByRole("button", { name: "Save email policy" })).toBeEnabled();
  vi.stubGlobal(
    "matchMedia",
    vi.fn(() => ({ matches: false })),
  );
  const smtpSection = document.getElementById("project-smtp");
  if (smtpSection === null) throw new Error("Missing SMTP configuration section");
  const scroll = vi.fn();
  smtpSection.scrollIntoView = scroll;
  fireEvent.click(projectSmtp);
  expect(scroll).toHaveBeenCalledWith({ behavior: "smooth" });
  await waitFor(() => {
    expect(document.getElementById("project-smtp")).toHaveFocus();
  });
});

it("reveals the Server Key once and clears even a retained DOM reference after acknowledgement", async () => {
  const secret = "test-server-key-one-time";
  const key = {
    id: "k1",
    key_id: "sk-key-id",
    display_prefix: "sk-",
    name: "Backend",
    created_at: time,
  } satisfies Schema<"ServerKey">;
  const clipboard = vi.fn(() => Promise.resolve());
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    value: { writeText: clipboard },
  });
  let created = false;
  const attempts: (string | null)[] = [];
  mount("/projects/p1/security/server-keys", async (request, url) => {
    if (url.pathname !== `${apiProject}/server-keys`) return;
    if (request.method === "POST") {
      expect(await request.json()).toEqual({ name: "Backend" });
      const attempt = request.headers.get("Idempotency-Key");
      expect(attempt).toMatch(/^console_/u);
      attempts.push(attempt);
      if (attempts.length === 1) return new Response(null, { status: 503 });
      expect(attempts[1]).toBe(attempts[0]);
      created = true;
      return Response.json({ key, credential: secret }, { status: 201 });
    }
    return Response.json({ items: created ? [key] : [] });
  });
  await submitKey();
  const open = async () => {
    fireEvent.click(await screen.findByRole("button", { name: "Create Server Key" }));
    return screen.getByRole("dialog", { name: "Create Server Key" });
  };
  const submit = (element: HTMLElement, name: string) => {
    const form = within(element);
    fireEvent.change(form.getByRole("textbox", { name: "Key name" }), { target: { value: name } });
    fireEvent.click(form.getByRole("button", { name: "Create key" }));
  };
  const form = await open();
  submit(form, "Backend");
  expect(await within(form).findByRole("alert")).toHaveTextContent(
    "The Control service is temporarily unavailable. Try again later.",
  );
  fireEvent.click(within(form).getByRole("button", { name: "Cancel" }));
  const reopened = await open();
  submit(reopened, "Different key");
  expect(await within(reopened).findByRole("alert")).toHaveTextContent(
    "Restore the previous inputs",
  );
  expect(attempts).toHaveLength(1);
  submit(reopened, "Backend");
  const dialog = await screen.findByRole("dialog", { name: "Store the server key" });
  const reveal = within(dialog);
  const rawValue = reveal.getByRole("textbox", { name: "Server key" });
  expect(rawValue).toHaveValue(secret);
  expect(reveal.getByRole("button", { name: "Done" })).toBeDisabled();
  fireEvent(dialog, new Event("cancel", { cancelable: true }));
  expect(dialog).toBeInTheDocument();
  expect(reveal.queryByRole("button", { name: "Close dialog" })).not.toBeInTheDocument();
  fireEvent.click(reveal.getByRole("button", { name: "Copy Server key" }));
  expect(await reveal.findByText("Copied to clipboard.")).toBeInTheDocument();
  expect(clipboard).toHaveBeenCalledWith(secret);
  fireEvent.click(reveal.getByRole("checkbox", { name: "I have stored this key securely" }));
  fireEvent.click(reveal.getByRole("button", { name: "Done" }));
  expect(rawValue).toHaveValue("");
  expect(dialog).not.toBeInTheDocument();
  expect(await screen.findByText("Backend")).toBeInTheDocument();
  expect(screen.queryByDisplayValue(secret)).not.toBeInTheDocument();
});

it("shows verified emails in the project directory, lookup result, user header, and identities", async () => {
  const user = {
    id: "u1",
    project_id: "p1",
    created_at: time,
    updated_at: time,
    revision: 1,
    status: "active",
    email: "primary@example.test",
  } satisfies Schema<"User">;
  const identity = {
    id: "i1",
    kind: "oidc",
    issuer: "https://provider.example.test",
    subject: "verified-subject",
    created_at: time,
    primary_profile: true,
    email: "linked@example.test",
  } satisfies Schema<"UserIdentity">;
  const users = `${apiProject}/users`;
  mount("/projects/p1/users", (_request, url) => {
    switch (url.pathname) {
      case users:
        return Response.json({ items: [user, { ...user, id: "u2", email: null }] });
      case `${users}/lookup`:
      case `${users}/u1`:
        return Response.json(user);
      case `${users}/u1/identities`:
        return Response.json({
          items: [
            identity,
            {
              ...identity,
              id: "i2",
              subject: "other-subject",
              email: null,
              primary_profile: false,
            },
          ],
        });
    }
    return undefined;
  });
  await submitKey();
  const directory = within(await screen.findByRole("table", { name: "Users" }));
  const columns = directory.getAllByRole("columnheader");
  expect(columns[0]).toHaveTextContent("User ID");
  expect(columns[1]).toHaveTextContent("Email");
  expect(directory.getByText(user.email).closest("bdi")).toHaveAttribute("dir", "ltr");
  expect(directory.getByRole("button", { name: "Copy email address" })).toBeVisible();
  expect(directory.getByText("—")).toBeVisible();

  fireEvent.change(screen.getByLabelText("Exact email address"), {
    target: { value: identity.email },
  });
  fireEvent.click(screen.getByRole("button", { name: "Look up user" }));
  const lookup = within(screen.getByRole("region", { name: "Look up by email" }));
  expect(await lookup.findByText(user.email)).toBeVisible();
  fireEvent.click(lookup.getByRole("link", { name: "u1" }));

  const identities = within(await screen.findByRole("table", { name: "User identities" }));
  expect(screen.getByText(user.email)).toBeVisible();
  expect(identities.getByRole("columnheader", { name: "Email" })).toBeVisible();
  expect(identities.getByText(identity.email).closest("bdi")).toHaveAttribute("dir", "ltr");
  expect(identities.getByText("—")).toBeVisible();
});

it("locates an exact user, scopes intent reads, and only offers Confirm once proof is ready", async () => {
  const user = {
    id: "u1",
    project_id: "p1",
    created_at: time,
    updated_at: time,
    revision: 1,
    status: "active",
  } satisfies Schema<"User">;
  const intent = {
    id: "i1",
    kind: "link",
    user_id: user.id,
    expires_at: "2099-01-01T00:00:00Z",
    status: "pending",
  } satisfies Schema<"IdentityMutationIntent">;
  const proofUrl = "https://runtime.invalid/auth/mutations/i1#proof-test";
  let created = false;
  let ready = false;
  let confirmed = false;
  const intents = `${apiProject}/identity-mutation-intents`;
  const { router } = mount("/projects/p1/users", async (request, url) => {
    if (url.pathname === `${apiProject}/users`) return Response.json({ items: [] });
    if (url.pathname === `${apiProject}/users/lookup`) {
      expect(request.method).toBe("POST");
      expect(await request.json()).toEqual({ email: "user@example.test" });
      return Response.json(user);
    }
    if (url.pathname === `${apiProject}/users/u1`) return Response.json(user);
    if (url.pathname === `${apiProject}/users/u1/identities`) return Response.json({ items: [] });
    if (url.pathname === intents) {
      if (request.method === "POST") {
        expect(await request.json()).toEqual({ kind: "link", user_id: "u1" });
        expect(request.headers.get("Idempotency-Key")).toMatch(/^console_/u);
        created = true;
        return Response.json({ intent, hosted_url: proofUrl }, { status: 201 });
      }
      expect(url.searchParams.get("user_id")).toBe("u1");
      return Response.json({
        items: created
          ? [
              {
                ...intent,
                ready_at: ready ? time : null,
                status: confirmed ? "confirmed" : "pending",
              },
            ]
          : [],
      });
    }
    if (url.pathname === `${intents}/i1/confirm` && request.method === "POST") {
      confirmed = true;
      return Response.json({ ...intent, ready_at: time, status: "confirmed" });
    }
    return undefined;
  });
  await submitKey();
  fireEvent.change(await screen.findByLabelText("Exact email address"), {
    target: { value: "user@example.test" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Look up user" }));
  fireEvent.click(await screen.findByRole("link", { name: "u1" }));
  fireEvent.click(await screen.findByRole("link", { name: "Identity Mutations" }));
  expect(router.state.location.search).toBe("?tab=identity-mutations");
  fireEvent.click(await screen.findByRole("button", { name: "Create intent" }));
  fireEvent.click(
    within(screen.getByRole("dialog")).getByRole("button", { name: "Create intent" }),
  );
  const dialog = within(await screen.findByRole("dialog", { name: "Copy the Hosted proof link" }));
  expect(dialog.getByRole("textbox", { name: "Hosted URL" })).toHaveValue(proofUrl);
  fireEvent.click(dialog.getByRole("checkbox"));
  fireEvent.click(dialog.getByRole("button", { name: "Done" }));
  expect(await screen.findByRole("button", { name: "Confirm" })).toBeDisabled();
  ready = true;
  fireEvent.click(screen.getByRole("button", { name: "Refresh intents" }));
  await waitFor(() => {
    expect(screen.getByRole("button", { name: "Confirm" })).toBeEnabled();
  });
  fireEvent.click(screen.getByRole("button", { name: "Confirm" }));
  fireEvent.click(
    within(screen.getByRole("dialog")).getByRole("button", { name: "Confirm mutation" }),
  );
  expect(await screen.findByText("confirmed")).toBeInTheDocument();
  expect(screen.queryByDisplayValue(proofUrl)).not.toBeInTheDocument();
});

it.each(["pagehide", "pageshow"])("clears an unsubmitted key on %s", async (type) => {
  const event = new PageTransitionEvent(type, { persisted: true });
  const { fetcher } = mount("/", () => undefined);
  const input = await screen.findByLabelText("Operator API key");
  fireEvent.change(input, { target: { value: "unsent-test-key" } });
  fireEvent(window, event);
  expect(input).toHaveValue("");
  expect(fetcher.mock.calls.every(([request]) => request.method === "GET")).toBe(true);
});

it("switches locale without losing page state and keeps the modal header focused", async () => {
  const { router, fetcher } = mount("/", (request, url) => {
    if (request.method === "POST" && url.pathname === "/control/v1/projects") {
      return Response.json(
        { code: "invalid_request", detail: "private diagnostics" },
        { status: 422 },
      );
    }
    return undefined;
  });
  fireEvent.change(await screen.findByLabelText("Operator API key"), {
    target: { value: "operator-test" },
  });
  fireEvent.change(screen.getByRole("combobox", { name: "Language" }), {
    target: { value: "zh-CN" },
  });
  expect(document.documentElement.lang).toBe("zh-CN");
  expect(document.title).toBe("OwlAuth 管理控制台");
  expect(screen.getByLabelText("管理员 API 密钥")).toHaveValue("operator-test");
  fireEvent.click(screen.getByRole("button", { name: "解锁控制台" }));
  expect(await screen.findByRole("link", { name: "Primary" })).toBeInTheDocument();
  fireEvent.change(screen.getByRole("searchbox"), { target: { value: "Pri" } });
  const count = fetcher.mock.calls.length;
  const location = router.state.location;

  fireEvent.change(screen.getByRole("combobox", { name: "语言" }), { target: { value: "en" } });
  expect(document.documentElement.lang).toBe("en");
  expect(document.title).toBe("OwlAuth Control Console");
  expect(screen.getByRole("searchbox")).toHaveValue("Pri");
  expect(screen.getByRole("link", { name: "Primary" })).toBeInTheDocument();
  expect(router.state.location).toBe(location);
  expect(fetcher).toHaveBeenCalledTimes(count);

  fireEvent.click(screen.getByRole("button", { name: "Create Project" }));
  const dialog = screen.getByRole("dialog", { name: "Create Project" });
  const entry = within(dialog);
  fireEvent.change(entry.getByRole("textbox", { name: "Name" }), {
    target: { value: "Unsaved name" },
  });
  fireEvent.click(entry.getByRole("button", { name: "Create Project" }));
  expect(await entry.findByRole("alert")).toHaveTextContent("The server rejected the request.");
  expect(entry.queryByRole("combobox", { name: "Language" })).not.toBeInTheDocument();
  expect(entry.getByRole("textbox", { name: "Name" })).toHaveValue("Unsaved name");
  expect(entry.queryByText(/private diagnostics/u)).not.toBeInTheDocument();
});

it("switches an open destructive decision and its existing toast without resetting the confirmation field", async () => {
  const { fetcher } = mount("/projects/p1/settings", (request, url) => {
    if (request.method === "GET" && url.pathname === `${apiProject}/policy`) {
      return Response.json({
        revision: 1,
        access_token_ttl_seconds: 3600,
        application_session_ttl_seconds: 86400,
        browser_session_ttl_seconds: 86400,
      });
    }
    if (request.method === "PATCH" && url.pathname === apiProject)
      return new Response(null, { status: 204 });
    return undefined;
  });
  await submitKey();
  expect(await screen.findByRole("link", { name: "Passwordless Email" })).toBeInTheDocument();
  fireEvent.change(await screen.findByLabelText(/Belongs to/u), { target: { value: "Platform" } });
  fireEvent.click(screen.getByRole("button", { name: "Save metadata" }));
  expect(await screen.findByText("Project metadata saved")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Delete Project" }));
  const decision = screen.getByRole("dialog", { name: "Permanently delete project?" });
  const entry = within(decision);
  fireEvent.change(entry.getByRole("textbox"), { target: { value: "Prim" } });
  expect(entry.getByRole("button", { name: "Delete Project" })).toBeDisabled();

  expect(entry.queryByRole("combobox", { name: "Language" })).not.toBeInTheDocument();
  expect(entry.getByRole("textbox")).toHaveValue("Prim");
  expect(fetcher.mock.calls.some(([request]) => request.method === "DELETE")).toBe(false);
});

it("previews a presentation draft and reloads the current revision after a conflict", async () => {
  let current: Schema<"ProjectPresentation"> = {
    accent_theme: "teal",
    color_scheme: "system",
    surface_style: "grid",
    show_powered_by: true,
    default_locale: "en",
    presentation_revision: 1,
  };
  const writes: unknown[] = [];
  mount("/projects/p1/settings", async (request, url) => {
    if (url.pathname === `${apiProject}/policy`)
      return Response.json({
        revision: 1,
        access_token_ttl_seconds: 3600,
        application_session_ttl_seconds: 86400,
        browser_session_ttl_seconds: 86400,
      });
    if (url.pathname !== `${apiProject}/presentation`) return undefined;
    if (request.method === "GET") return Response.json(current);
    writes.push(await request.json());
    if (writes.length === 1) {
      current = {
        ...current,
        color_scheme: "dark",
        default_locale: "ar",
        presentation_revision: 2,
      };
      return Response.json({ status: 409 }, { status: 409 });
    }
    current = { ...current, accent_theme: "rose", presentation_revision: 3 };
    return Response.json(current);
  });
  await submitKey();
  fireEvent.click(await screen.findByRole("radio", { name: "Rose" }));
  const preview = screen.getByText("Live preview").nextElementSibling;
  expect(preview).toHaveAttribute("data-theme", "rose");
  expect(preview).toHaveAttribute("lang", "en");
  expect(preview).toHaveTextContent("Sign in to Example App");
  expect(preview?.querySelector('[aria-hidden="true"]')).toHaveClass("h-[3px]", "bg-owl-accent");

  const scheme = screen.getByRole("combobox", { name: "Color scheme" });
  scheme.focus();
  fireEvent.keyDown(scheme, { key: "ArrowDown" });
  fireEvent.keyDown(scheme, { key: "End" });
  fireEvent.keyDown(scheme, { key: "Enter" });
  expect(scheme).toHaveFocus();
  expect(preview).toHaveAttribute("data-color-scheme", "dark");

  fireEvent.click(screen.getByRole("combobox", { name: "Background" }));
  fireEvent.click(screen.getByRole("option", { name: "Plain" }));
  expect(preview).toHaveAttribute("data-surface", "plain");

  const language = screen.getByRole("combobox", { name: "Default language" });
  fireEvent.click(language);
  const localeOptions = within(screen.getByRole("listbox"));
  expect(localeOptions.getAllByRole("option")).toHaveLength(10);
  fireEvent.click(localeOptions.getByRole("option", { name: "Français" }));
  expect(preview).toHaveAttribute("lang", "fr");
  expect(preview).toHaveAttribute("dir", "ltr");
  expect(preview).toHaveTextContent("Se connecter à Example App");
  expect(preview).toHaveTextContent("Continuer avec une adresse e-mail");
  expect(preview).toHaveTextContent("Protégé par OwlAuth");
  fireEvent.click(language);
  const arabic = within(screen.getByRole("listbox")).getByRole("option", { name: "العربية" });
  expect(arabic).toHaveAttribute("lang", "ar");
  fireEvent.click(arabic);
  expect(preview).toHaveAttribute("lang", "ar");
  expect(preview).toHaveAttribute("dir", "rtl");
  expect(preview).toHaveTextContent("تسجيل الدخول إلى Example App");
  expect(preview).toHaveTextContent("المتابعة بالبريد الإلكتروني");
  expect(preview).toHaveTextContent("الحماية بواسطة OwlAuth");

  fireEvent.click(screen.getByRole("button", { name: "Save presentation" }));
  const reload = await screen.findByRole("button", { name: "Reload current settings" });
  expect(writes).toEqual([
    expect.objectContaining({
      expected_revision: 1,
      accent_theme: "rose",
      color_scheme: "dark",
      surface_style: "plain",
      default_locale: "ar",
    }),
  ]);
  expect(screen.queryByRole("button", { name: "Save presentation" })).not.toBeInTheDocument();
  fireEvent.click(reload);
  await waitFor(() => {
    expect(screen.getByRole("radio", { name: "Teal" })).toBeChecked();
  });
  expect(screen.getByText("Live preview").nextElementSibling).toHaveAttribute(
    "data-color-scheme",
    "dark",
  );
  fireEvent.click(screen.getByRole("radio", { name: "Rose" }));
  fireEvent.click(screen.getByRole("button", { name: "Save presentation" }));
  await waitFor(() => {
    expect(screen.getByRole("button", { name: "Save presentation" })).toBeDisabled();
  });
  expect(writes[1]).toEqual(
    expect.objectContaining({ expected_revision: 2, default_locale: "ar", accent_theme: "rose" }),
  );
});

it("returns to Projects after deleting even with an unsaved settings draft", async () => {
  let deleted = false;
  const { router } = mount("/projects/p1/settings", (request, url) => {
    if (request.method === "DELETE" && url.pathname === apiProject) {
      deleted = true;
      return new Response(null, { status: 204 });
    }
    if (url.pathname === `${apiProject}/policy`)
      return Response.json({
        revision: 1,
        access_token_ttl_seconds: 300,
        application_session_ttl_seconds: 600,
        browser_session_ttl_seconds: 1200,
      });
    return undefined;
  });
  await submitKey();
  fireEvent.change(await screen.findByRole("textbox", { name: "Name" }), {
    target: { value: "Unsaved draft" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Delete Project" }));
  const dialog = within(screen.getByRole("dialog", { name: "Permanently delete project?" }));
  fireEvent.change(dialog.getByRole("textbox"), { target: { value: project.name } });
  fireEvent.click(dialog.getByRole("button", { name: "Delete Project" }));
  await waitFor(() => {
    expect(router.state.location.pathname).toBe(consolePath);
  });
  expect(deleted).toBe(true);
  expect(
    screen.queryByRole("dialog", { name: "Discard unsaved changes?" }),
  ).not.toBeInTheDocument();
});

it("keeps a typed operator key in the input after a network error only", async () => {
  let exchanges = 0;
  mount("/", (request, url) => {
    if (url.pathname === "/control/console/session" && request.method === "POST") {
      exchanges += 1;
      if (exchanges === 1) throw new TypeError("Failed to fetch");
      return Response.json({ code: "unauthorized" }, { status: 401 });
    }
    return undefined;
  });
  const input = await screen.findByLabelText("Operator API key");
  fireEvent.change(input, { target: { value: "retry-fixture" } });
  const unlock = screen.getByRole("button", { name: "Unlock console" });
  await act(async () => {
    fireEvent.click(unlock);
    await Promise.resolve();
  });
  expect(await screen.findByRole("alert")).toHaveTextContent("The console could not be reached");
  expect(screen.getByLabelText("Operator API key")).toHaveValue("retry-fixture");
  await act(async () => {
    fireEvent.click(unlock);
    await Promise.resolve();
  });
  expect(await screen.findByRole("alert")).toHaveTextContent("The operator key is invalid");
  expect(screen.getByLabelText("Operator API key")).toHaveValue("");
});

it.each([
  { description: "HTTP 403", response: () => new Response(null, { status: 403 }) },
  { description: "malformed response", response: () => Response.json({}) },
])("clears the key after $description without calling it invalid", async ({ response }) => {
  mount("/", (request) => (request.method === "POST" ? response() : undefined));
  await submitKey("do-not-retain");
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "The console could not verify the session",
  );
  expect(screen.getByLabelText("Operator API key")).toHaveValue("");
});

it("shows JWKS and issuer endpoints using the public project ID and labels software custody", async () => {
  mount("/projects/p1/security/signing-keys", (_, url) => {
    if (url.pathname === `${apiProject}/signing-keys`)
      return Response.json({
        items: [
          { key_id: "fixture-key", status: "active", provider_id: "software", created_at: time },
        ],
      });
    return undefined;
  });
  await submitKey();
  const section = within(
    await screen.findByRole("region", { name: "Token verification endpoints" }),
  );
  expect(
    await section.findByText(
      `${system.auth_url}/projects/${project.public_id}/.well-known/jwks.json`,
    ),
  ).toBeVisible();
  expect(section.getByText(`${system.auth_url}/projects/${project.public_id}`)).toBeVisible();
  expect(await screen.findByRole("columnheader", { name: "Key custody" })).toBeVisible();
  expect(screen.getByText("Built-in software")).toBeVisible();
});
