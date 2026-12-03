import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { StrictMode } from "react";
import { createMemoryRouter, RouterProvider } from "react-router";
import { vi } from "vitest";

import type { Schema } from "../api/client";
import { ControlRoot } from "./ControlRoot";
import { controlRoutes } from "./router";

const time = "2026-01-01T12:00:00Z";
const consolePath = "/control/console";
const system: Schema<"SystemCapabilities"> = {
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
          return Response.json(system);
        case "/control/v1/projects":
          return Response.json({ items: [project] });
        case apiProject:
          return Response.json(project);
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
    throw new Error(`Unexpected ${request.method} ${url.pathname}`);
  });
  vi.stubGlobal("fetch", fetcher);
  const router = createMemoryRouter(controlRoutes, {
    basename: consolePath,
    initialEntries: [`${consolePath}${path}`],
  });
  render(
    <StrictMode>
      <ControlRoot>
        <RouterProvider router={router} />
      </ControlRoot>
    </StrictMode>,
  );
  return { router, fetcher };
}
function submitKey(key = "operator-test") {
  const input = screen.getByLabelText("Operator API key");
  expect(input).toHaveFocus();
  expect(input).toHaveAttribute("type", "password");
  fireEvent.change(input, { target: { value: key } });
  fireEvent.click(screen.getByRole("button", { name: "Unlock console" }));
  expect(input).toHaveValue("");
}

it("fails closed at the focused entry and reveals neither server details nor private route data", async () => {
  const { fetcher } = mount("/projects/p1/security/server-keys", () =>
    Response.json({ detail: "private diagnostic" }, { status: 401 }),
  );
  submitKey("bad-key");
  expect(await screen.findByRole("alert")).toHaveTextContent("The API key could not be verified.");
  expect(document.body).not.toHaveTextContent(/private diagnostic|bad-key|deployment-test/u);
  expect(screen.getByLabelText("Operator API key")).toHaveFocus();
  expect(fetcher).toHaveBeenCalledOnce();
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
  submitKey();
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
  expect(screen.getByRole("combobox", { name: "Switch project" })).toHaveValue("p4");
});

it("switches provider creation defaults without overwriting customized fields", async () => {
  mount("/projects/p1/authentication/providers", (_request, url) => {
    if (url.pathname === `${apiProject}/providers`) return Response.json({ items: [] });
    return undefined;
  });
  submitKey();
  fireEvent.click(await screen.findByRole("button", { name: "Create Provider" }));
  const kind = screen.getByLabelText("Provider kind");
  const issuer = screen.getByLabelText("Issuer URL");
  const scopes = screen.getByLabelText("Scopes");
  expect(kind).toHaveValue("oidc");
  expect(issuer).toHaveValue("");
  expect(scopes).toHaveValue("openid\nprofile\nemail");
  fireEvent.change(kind, { target: { value: "github" } });
  expect(issuer).toHaveValue("https://github.com");
  expect(scopes).toHaveValue("read:user\nuser:email");
  fireEvent.change(issuer, { target: { value: "https://issuer.example" } });
  fireEvent.change(kind, { target: { value: "oidc" } });
  expect(issuer).toHaveValue("https://issuer.example");
  expect(scopes).toHaveValue("openid\nprofile\nemail");
  fireEvent.change(scopes, { target: { value: "profile\ncustom" } });
  fireEvent.change(kind, { target: { value: "github" } });
  expect(issuer).toHaveValue("https://issuer.example");
  expect(scopes).toHaveValue("profile\ncustom");
});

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
  submitKey();
  expect(await screen.findByRole("heading", { name: "Portal" })).toBeInTheDocument();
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

it("validates enabled email locally and points a disabled project to Settings and SMTP", async () => {
  const policy = { enabled: false, otp_enabled: false, magic_link_enabled: false, revision: 4 };
  const save = vi.fn();
  mount("/projects/p1/authentication/email", (request, url) => {
    switch (url.pathname) {
      case "/control/v1/system":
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
  submitKey();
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
  fireEvent.click(projectSmtp);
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
  submitKey();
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
  fireEvent.click(reveal.getByRole("button", { name: "Copy server key" }));
  expect(await reveal.findByText("Copied to clipboard.")).toBeInTheDocument();
  expect(clipboard).toHaveBeenCalledWith(secret);
  fireEvent.click(reveal.getByRole("checkbox", { name: "I have stored this key securely" }));
  fireEvent.click(reveal.getByRole("button", { name: "Done" }));
  expect(rawValue).toHaveValue("");
  expect(dialog).not.toBeInTheDocument();
  expect(await screen.findByText("Backend")).toBeInTheDocument();
  expect(screen.queryByDisplayValue(secret)).not.toBeInTheDocument();
});

it("locates an exact user, scopes intent reads, and only offers Control Confirm once proof is ready", async () => {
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
  submitKey();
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
  expect(await screen.findByRole("button", { name: "Control Confirm" })).toBeDisabled();
  ready = true;
  fireEvent.click(screen.getByRole("button", { name: "Refresh intents" }));
  await waitFor(() => {
    expect(screen.getByRole("button", { name: "Control Confirm" })).toBeEnabled();
  });
  fireEvent.click(screen.getByRole("button", { name: "Control Confirm" }));
  fireEvent.click(
    within(screen.getByRole("dialog")).getByRole("button", { name: "Confirm mutation" }),
  );
  expect(await screen.findByText("confirmed")).toBeInTheDocument();
  expect(screen.queryByDisplayValue(proofUrl)).not.toBeInTheDocument();
});

it.each([new Event("pagehide"), new PageTransitionEvent("pageshow", { persisted: true })])(
  "clears an unsubmitted key on %s",
  (event) => {
    const { fetcher } = mount("/", () => undefined);
    const input = screen.getByLabelText("Operator API key");
    fireEvent.change(input, { target: { value: "unsent-test-key" } });
    fireEvent(window, event);
    expect(input).toHaveValue("");
    expect(fetcher).not.toHaveBeenCalled();
  },
);

it("switches live locale on locked, unlocked, and modal surfaces without losing state", async () => {
  const { router, fetcher } = mount("/", (request, url) => {
    if (request.method === "POST" && url.pathname === "/control/v1/projects") {
      return Response.json(
        { code: "invalid_request", detail: "private diagnostics" },
        { status: 422 },
      );
    }
    return undefined;
  });
  fireEvent.change(screen.getByLabelText("Operator API key"), {
    target: { value: "operator-test" },
  });
  fireEvent.click(screen.getByRole("button", { name: "中文" }));
  expect(document.documentElement.lang).toBe("zh-CN");
  expect(document.title).toBe("OwlAuth 管理控制台");
  expect(screen.getByLabelText("管理员 API 密钥")).toHaveValue("operator-test");
  fireEvent.click(screen.getByRole("button", { name: "解锁控制台" }));
  expect(await screen.findByRole("link", { name: "Primary" })).toBeInTheDocument();
  fireEvent.change(screen.getByRole("searchbox"), { target: { value: "Pri" } });
  const count = fetcher.mock.calls.length;
  const location = router.state.location;

  fireEvent.click(screen.getByRole("button", { name: "EN" }));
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
  fireEvent.click(entry.getByRole("button", { name: "中文" }));
  expect(screen.getByRole("dialog", { name: "创建项目" })).toBe(dialog);
  expect(entry.getByRole("textbox", { name: "名称" })).toHaveValue("Unsaved name");
  expect(entry.getByRole("alert")).toHaveTextContent("服务器拒绝了请求。");
  expect(entry.queryByText(/private diagnostics/u)).not.toBeInTheDocument();
  expect(document.documentElement.lang).toBe("zh-CN");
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
  submitKey();
  expect(await screen.findByRole("link", { name: "Passwordless Email" })).toBeInTheDocument();
  fireEvent.change(await screen.findByLabelText(/Belongs to/u), { target: { value: "Platform" } });
  fireEvent.click(screen.getByRole("button", { name: "Save metadata" }));
  expect(await screen.findByText("Project metadata saved")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Delete Project" }));
  const decision = screen.getByRole("dialog", { name: "Permanently delete project?" });
  const entry = within(decision);
  fireEvent.change(entry.getByRole("textbox"), { target: { value: "Prim" } });
  expect(entry.getByRole("button", { name: "Delete Project" })).toBeDisabled();

  fireEvent.click(entry.getByRole("button", { name: "中文" }));
  expect(screen.getByRole("link", { name: "无密码邮件" })).toBeInTheDocument();
  expect(screen.getByRole("dialog", { name: "永久删除项目？" })).toBe(decision);
  expect(entry.getByText(/删除无法撤销/u)).toBeInTheDocument();
  expect(entry.getByRole("button", { name: "删除项目" })).toBeDisabled();
  expect(entry.getByRole("textbox")).toHaveValue("Prim");
  expect(screen.getByText("项目信息已保存")).toBeInTheDocument();
  expect(fetcher.mock.calls.some(([request]) => request.method === "DELETE")).toBe(false);
});
