import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { StrictMode } from "react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import type { MockInstance } from "vitest";

import { App } from "./App";
import { defaultPresentation } from "./bootstrap";
import type { InteractionBootstrap, MagicBootstrap, MutationBootstrap } from "./bootstrap";
import { hostedNavigation } from "./client";
import { catalogs } from "./i18n/catalogs";
import { SUPPORTED_LOCALES } from "../shared/i18n/locale";

const id = "849a1f6b-77a5-41c3-9ab3-2dd26364f655";
const challenge = "17b2233c-1907-4ed6-95d0-cf710b67ec60";
const challenge2 = "b69872ba-5691-42c8-8bf0-2ed9069b68b2";
const secondSlot = "5b3d9e12-294f-4275-a5ff-b0f77e193ebf";
const token = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";
const project = {
  project_public_id: "prj_test",
  project_name: "Example Project",
  csrf: "csrf",
  presentation: defaultPresentation,
};
const apiRoot = "/runtime/v1/projects/prj_test/auth";
const interactionRoot = `${apiRoot}/interactions/${id}`;
const appUrl = "https://application.test/callback?state=123";
const activeUntil = () => new Date(Date.now() + 600_000).toISOString();

function interaction(overrides: Partial<InteractionBootstrap> = {}): InteractionBootstrap {
  return {
    ...project,
    application_id: "app_test",
    application_name: "Example App",
    interaction_id: id,
    providers: [
      { key: "work", display_name: "Work Account", kind: "oidc" },
      { key: "github", display_name: "GitHub", kind: "github" },
    ],
    email_proof_modes: ["otp", "magic_link"],
    session_reuse_available: true,
    status: "started",
    expires_at: activeUntil(),
    ...overrides,
  };
}

const fetchMock = vi.fn<(request: Request) => Promise<Response>>();
let replace: MockInstance<typeof hostedNavigation.replace>;

beforeEach(() => {
  const base = document.createElement("meta");
  base.name = "owlauth-runtime-base";
  base.content = "/runtime/";
  document.head.append(base);
  vi.stubGlobal("fetch", fetchMock);
  replace = vi.spyOn(hostedNavigation, "replace").mockImplementation(() => undefined);
});

afterEach(() => {
  window.history.replaceState(null, "", "/");
  document.head.querySelector('meta[name="owlauth-runtime-base"]')?.remove();
  fetchMock.mockReset();
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function json(data: unknown, status = 200) {
  fetchMock.mockResolvedValueOnce(Response.json(data, { status }));
}

function click(name: string | RegExp, region: Pick<typeof screen, "getByRole"> = screen) {
  fireEvent.click(region.getByRole("button", { name }));
}

function text(
  label: string,
  value: string,
  region: Pick<typeof screen, "getByLabelText"> = screen,
) {
  fireEvent.change(region.getByLabelText(label), { target: { value } });
}

function showLogin(overrides?: Partial<InteractionBootstrap>) {
  render(<App bootstrap={{ flow: "interaction", data: interaction(overrides) }} />);
}

async function request(index: number, pathname: string, body: object) {
  const sent = fetchMock.mock.calls[index]?.[0];
  expect(sent).toBeInstanceOf(Request);
  if (sent === undefined) throw new Error("Expected a fetch request");
  const url = new URL(sent.url);
  expect(url.origin).toBe(window.location.origin);
  expect(url.pathname).toBe(pathname);
  expect(url.search).toBe("");
  expect(sent.method).toBe("POST");
  expect(sent.mode).toBe("cors");
  expect(sent.credentials).toBe("same-origin");
  expect(sent.redirect).toBe("error");
  expect(await sent.json()).toEqual(body);
}

test("lists social methods first and keeps server provider order; POSTs the selected provider and replaces navigation", async () => {
  const destination = "https://identity.test/authorize?state=abc";
  json({ url: destination });
  showLogin();
  expect(
    within(screen.getByRole("region", { name: "Sign in to Example App" }))
      .getAllByRole("button")
      .map((element) => element.textContent),
  ).toEqual([
    "Continue with your existing session",
    "Continue with Work Account",
    "Continue with GitHub",
    "Send verification code",
  ]);
  click("Continue with Work Account");
  await waitFor(() => {
    expect(replace).toHaveBeenCalledExactlyOnceWith(new URL(destination));
  });
  await request(0, `${interactionRoot}/provider`, { csrf: project.csrf, provider_key: "work" });
});

test("marks the last provider without moving it ahead of other providers or Quick continue", () => {
  showLogin({ last_used_method: { kind: "provider", provider_key: "github" } });
  const buttons = within(screen.getByRole("region")).getAllByRole("button");
  expect(buttons).toHaveLength(4);
  expect(buttons[0]).toHaveTextContent("Continue with your existing session");
  expect(buttons[1]).toHaveAccessibleName("Continue with Work Account");
  expect(buttons[2]).toHaveAccessibleName("Continue with GitHub Last used");
  expect(screen.getAllByText("Last used")).toHaveLength(1);
});

test("marks email and defaults to the last successful email proof mode", async () => {
  json({ challenge_id: challenge, expires_at: activeUntil() }, 202);
  showLogin({ last_used_method: { kind: "email", email_mode: "magic_link" } });
  const badge = screen.getByText("Last used");
  expect(badge.closest("label")).toHaveTextContent("Email address");
  expect(screen.getByRole("radio", { name: "Sign-in link" })).toBeChecked();
  text("Email address Last used", "person@example.com");
  click("Send sign-in link");
  await screen.findByRole("heading", { name: "Check your email" });
  expect(screen.queryByText("Last used")).not.toBeInTheDocument();
  await request(0, `${interactionRoot}/email/challenges`, {
    csrf: project.csrf,
    email: "person@example.com",
    method: "magic_link",
    lang: "en",
  });
});

test.each(SUPPORTED_LOCALES)(
  "localizes the last-used provider badge and direction in %s",
  (locale) => {
    window.history.replaceState(null, "", `?lang=${locale}`);
    showLogin({ last_used_method: { kind: "provider", provider_key: "github" } });
    const badge = screen.getByText(catalogs[locale].lastUsed);
    expect(badge.closest("button")).toHaveTextContent("GitHub");
    expect(document.documentElement).toHaveAttribute("lang", locale);
    expect(document.documentElement).toHaveAttribute("dir", locale === "ar" ? "rtl" : "ltr");
  },
);

test("reuses the existing session only on click and supports a native final callback", async () => {
  const destination = "com.example.native:/callback?state=abc";
  json({ url: destination });
  showLogin();
  expect(fetchMock).not.toHaveBeenCalled();
  click("Continue with your existing session");
  await waitFor(() => {
    expect(replace).toHaveBeenCalledExactlyOnceWith(new URL(destination));
  });
  await request(0, `${interactionRoot}/session/reuse`, { csrf: project.csrf });
});

test.each([{ status: "consumed" } as const, { expires_at: "2000-01-01T00:00:00Z" }])(
  "focuses the login terminal without providing mutation buttons (%j)",
  (change) => {
    showLogin(change);
    const heading = screen.getByRole("heading", { level: 1 });
    expect(heading).toHaveFocus();
    expect(heading.parentElement).toHaveAttribute("aria-live", "polite");
    expect(within(screen.getByRole("region")).queryByRole("button")).not.toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  },
);

test.each(["invalid", "unavailable"] as const)(
  "shows the same neutral terminal for unverified %s responses",
  (code) => {
    render(<App bootstrap={{ flow: "error", code, presentation: defaultPresentation }} />);
    expect(screen.getByRole("heading", { name: catalogs.en.failedTitle })).toHaveFocus();
    expect(screen.getByText(catalogs.en.failedHelp)).toBeVisible();
    expect(within(screen.getByRole("region")).queryByRole("button")).not.toBeInTheDocument();
    expect(screen.queryByRole("link")).not.toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
    expect(replace).not.toHaveBeenCalled();
  },
);

test("the error terminal honors project presentation after hydration", () => {
  render(
    <App
      bootstrap={{
        flow: "error",
        code: "invalid",
        presentation: {
          ...defaultPresentation,
          accent_theme: "amber",
          surface_style: "plain",
          show_powered_by: false,
        },
      }}
    />,
  );
  expect(screen.getByRole("heading", { name: catalogs.en.failedTitle })).toBeVisible();
  expect(screen.getByRole("region").className).not.toContain("shadow-");
  expect(screen.getByRole("region").querySelector('[class*="h-[3px]"]')).toBeNull();
  expect(screen.queryByText("Secured by OwlAuth")).not.toBeInTheDocument();
  expect(screen.getByRole("combobox")).toBeVisible();
});

test("a completed login uses its original language and does not offer a fake return action", () => {
  render(
    <App
      bootstrap={{
        flow: "error",
        code: "ended",
        ui_locale: "ja",
        presentation: defaultPresentation,
      }}
    />,
  );
  expect(screen.getByRole("heading", { name: catalogs.ja.signInEnded })).toHaveFocus();
  expect(screen.getByText(catalogs.ja.signInEndedHelp)).toBeVisible();
  expect(within(screen.getByRole("region")).queryByRole("button")).not.toBeInTheDocument();
  expect(screen.queryByRole("link")).not.toBeInTheDocument();
});

test.each(["pageshow", "submit"] as const)("rechecks a mounted login deadline on %s", (event) => {
  vi.useFakeTimers({ toFake: ["Date"] });
  const now = Date.now();
  window.history.replaceState(
    null,
    "",
    `/runtime/auth/interactions/${id}.local-proof?code=private&lang=en#fragment`,
  );
  showLogin({ expires_at: new Date(now + 60_000).toISOString() });
  vi.setSystemTime(now + 60_001);
  if (event === "pageshow") {
    act(() => {
      window.dispatchEvent(new Event("pageshow"));
    });
  } else {
    click("Continue with GitHub");
  }
  expect(screen.getByRole("heading", { name: catalogs.en.signInExpired })).toHaveFocus();
  expect(window.location.pathname).toBe("/runtime/auth/");
  expect(window.location.search).toBe("?lang=en");
  expect(window.location.hash).toBe("");
  expect(fetchMock).not.toHaveBeenCalled();
});

test("inline email validates, and preserves the address after a non-JSON error", async () => {
  fetchMock.mockResolvedValueOnce(new Response("PRIVATE UPSTREAM ERROR", { status: 502 }));
  showLogin();
  expect(screen.getByRole("radio", { name: "Verification code" })).toBeChecked();
  text("Email address", "invalid");
  click("Send verification code");
  expect(screen.getByRole("alert")).toHaveTextContent("Enter a valid email address");
  expect(fetchMock).not.toHaveBeenCalled();
  text("Email address", "owl@example.test");
  click("Send verification code");
  expect(await screen.findByRole("alert")).toHaveTextContent("We couldn’t send the email");
  expect(screen.getByLabelText("Email address")).toHaveValue("owl@example.test");
  expect(screen.queryByText(/PRIVATE UPSTREAM ERROR/)).not.toBeInTheDocument();
});

test("OTP refuses malformed input, preserves the step after a wrong code, resends after 30 seconds, and verifies the newest challenge", async () => {
  json({ challenge_id: challenge, expires_at: activeUntil() }, 202);
  json(
    { code: "unauthorized", message: "Invalid or missing credentials", request_id: "example" },
    401,
  );
  json({ challenge_id: challenge2, expires_at: activeUntil() }, 202);
  json({ url: appUrl });
  showLogin();
  text("Email address", "owl@example.test");
  vi.useFakeTimers({ toFake: ["performance", "setInterval", "clearInterval"] });
  click("Send verification code");
  await screen.findByRole("heading", { name: "Enter your verification code" });
  await request(0, `${interactionRoot}/email/challenges`, {
    csrf: project.csrf,
    email: "owl@example.test",
    method: "otp",
    lang: "en",
  });
  expect(screen.getByLabelText("Verification code")).toHaveAttribute(
    "autocomplete",
    "one-time-code",
  );
  expect(screen.getByRole("button", { name: "Send a new code in 30s" })).toBeDisabled();
  click("Verify code");
  expect(screen.getByRole("alert")).toHaveTextContent("Enter the six-digit verification code.");
  expect(fetchMock).toHaveBeenCalledTimes(1);
  text("Verification code", "123456");
  click("Verify code");
  expect(await screen.findByRole("alert")).toHaveTextContent("That code is invalid or expired");
  await request(1, `${interactionRoot}/email/otp/verify`, {
    csrf: project.csrf,
    challenge_id: challenge,
    code: "123456",
  });
  expect(screen.getByLabelText("Verification code")).toHaveValue("123456");
  act(() => {
    vi.advanceTimersByTime(29_000);
  });
  expect(screen.getByRole("button", { name: "Send a new code in 1s" })).toBeDisabled();
  act(() => {
    vi.advanceTimersByTime(1_000);
  });
  click("Send a new code");
  await waitFor(() => {
    expect(screen.getByLabelText("Verification code")).toHaveValue("");
  });
  await request(2, `${interactionRoot}/email/challenges`, {
    csrf: project.csrf,
    email: "owl@example.test",
    method: "otp",
    lang: "en",
  });
  text("Verification code", "654321");
  click("Verify code");
  await waitFor(() => {
    expect(replace).toHaveBeenCalledExactlyOnceWith(new URL(appUrl));
  });
  await request(3, `${interactionRoot}/email/otp/verify`, {
    csrf: project.csrf,
    challenge_id: challenge2,
    code: "654321",
  });
});

test("shows magic-link delivery, cooldown, and a usable code recovery explanation without issuing a forbidden method switch", async () => {
  json({ challenge_id: challenge, expires_at: activeUntil() }, 202);
  showLogin();
  fireEvent.click(screen.getByRole("radio", { name: "Sign-in link" }));
  text("Email address", "owl@example.test");
  click("Send sign-in link");
  await screen.findByRole("heading", { name: "Check your email" });
  expect(screen.getByRole("button", { name: /^Send a new link in/ })).toBeDisabled();
  expect(screen.getByRole("button", { name: "Use a different email" })).toBeEnabled();
  click("Use a verification code instead");
  expect(screen.getByRole("status")).toHaveTextContent("start a new sign-in");
  await request(0, `${interactionRoot}/email/challenges`, {
    csrf: project.csrf,
    email: "owl@example.test",
    method: "magic_link",
    lang: "en",
  });
  expect(fetchMock).toHaveBeenCalledTimes(1);
});

const magic: MagicBootstrap = {
  ...project,
  mutation: false,
  challenge_id: challenge,
  action: `/v1/projects/prj_test/auth/interactions/${id}/email/magic/confirm`,
  after: null,
  transferToken: token,
};

test("magic handoff waits for explicit confirmation even with StrictMode, then submits the token to the mounted Runtime plane", async () => {
  json({ url: appUrl });
  render(
    <StrictMode>
      <App bootstrap={{ flow: "email-magic", data: magic }} />
    </StrictMode>,
  );
  expect(screen.getByRole("heading", { name: "Confirm email sign-in" })).toHaveFocus();
  expect(fetchMock).not.toHaveBeenCalled();
  click("Continue sign-in");
  await waitFor(() => {
    expect(replace).toHaveBeenCalledExactlyOnceWith(new URL(appUrl));
  });
  await request(0, `${interactionRoot}/email/magic/confirm`, {
    csrf: project.csrf,
    challenge_id: challenge,
    transfer_token: token,
  });
});

test("a page opened without a transfer token cannot submit a magic proof", () => {
  render(<App bootstrap={{ flow: "email-magic", data: { ...magic, transferToken: null } }} />);
  expect(screen.getByRole("heading", { name: "This email link is incomplete" })).toHaveFocus();
  expect(within(screen.getByRole("region")).queryByRole("button")).not.toBeInTheDocument();
  expect(fetchMock).not.toHaveBeenCalled();
});

const mutationMagic: MagicBootstrap = {
  ...magic,
  mutation: true,
  action: `/v1/projects/prj_test/auth/identity-mutations/${id}/slots/${secondSlot}/email/magic/confirm`,
  after: `/auth/identity-mutations/${id}`,
};

test("mutation magic validates the action and returns to the same intent, mounted under the Runtime base", async () => {
  json({ slot: { id: secondSlot, purpose: "new_identity", verified: true } });
  render(<App bootstrap={{ flow: "identity-mutation-magic", data: mutationMagic }} />);
  expect(fetchMock).not.toHaveBeenCalled();
  click("Confirm email address");
  await waitFor(() => {
    expect(replace).toHaveBeenCalledExactlyOnceWith(
      new URL(`/runtime/auth/identity-mutations/${id}?lang=en`, window.location.origin),
    );
  });
  await request(0, `${apiRoot}/identity-mutations/${id}/slots/${secondSlot}/email/magic/confirm`, {
    csrf: project.csrf,
    challenge_id: challenge,
    transfer_token: token,
  });
});

test.each([
  { action: "https://another.test" + mutationMagic.action },
  { action: mutationMagic.action + "?wrong=1" },
  { action: mutationMagic.action.replace("prj_test", "prj_other") },
  { action: mutationMagic.action.replace("slots", "slots/../slots") },
  { after: `/auth/identity-mutations/${secondSlot}` },
  { after: "/control/" },
])(
  "never releases the magic proof when the action or return path is invalid (%j)",
  async (overrides) => {
    render(
      <App
        bootstrap={{ flow: "identity-mutation-magic", data: { ...mutationMagic, ...overrides } }}
      />,
    );
    click("Confirm email address");
    expect(await screen.findByRole("alert")).toHaveTextContent("We couldn’t confirm");
    expect(fetchMock).not.toHaveBeenCalled();
    expect(replace).not.toHaveBeenCalled();
  },
);

const logout = { ...project, preparation_id: id, expires_at: activeUntil() };

test("logout confirms using the prep UUID despite a skewed browser clock", async () => {
  window.history.replaceState(null, "", `/runtime/auth/browser-logout/${id}.secret-handle`);
  json({ url: appUrl });
  try {
    render(
      <App
        bootstrap={{
          flow: "browser-logout",
          data: { ...logout, expires_at: "2000-01-01T00:00:00Z" },
        }}
      />,
    );
    click("Sign out");
    await waitFor(() => {
      expect(replace).toHaveBeenCalledExactlyOnceWith(new URL(appUrl));
    });
    await request(0, `${apiRoot}/browser-logout/${id}/confirm`, { csrf: project.csrf });
  } finally {
    window.history.replaceState(null, "", "/");
  }
});

test("cancelling logout does not send a command or change location", () => {
  render(<App bootstrap={{ flow: "browser-logout", data: logout }} />);
  click("Cancel");
  expect(screen.getByRole("heading", { name: "Sign-out cancelled" })).toHaveFocus();
  expect(fetchMock).not.toHaveBeenCalled();
  expect(replace).not.toHaveBeenCalled();
});

test("proves both mutation slots independently, then confirms proof readiness without claiming ownership changed", async () => {
  const mutation: MutationBootstrap = {
    ...project,
    intent_id: id,
    kind: "merge",
    status: "pending",
    expires_at: activeUntil(),
    providers: [],
    email_proof_modes: ["otp"],
    slots: [
      { id: challenge2, purpose: "existing_identity", verified: false },
      { id: secondSlot, purpose: "new_identity", verified: false },
    ],
  };
  for (const slot of mutation.slots) {
    json({ challenge_id: challenge, expires_at: activeUntil() }, 202);
    json({ slot: { ...slot, verified: true } });
  }
  json({ intent_id: id, status: "pending", surviving_user_id: null });
  render(<App bootstrap={{ flow: "identity-mutation", data: mutation }} />);
  expect(screen.getByRole("heading", { level: 1, name: "Merge accounts" })).toHaveFocus();
  const confirm = screen.getByRole("button", { name: "Complete verification" });
  for (const [index, slot] of mutation.slots.entries()) {
    expect(confirm).toBeDisabled();
    const label = index === 0 ? "Existing identity" : "Second account";
    const area = within(screen.getByRole("region", { name: label }));
    expect(area.getByText("pending")).toBeInTheDocument();
    click("Verify by email", area);
    text("Email address", "owl@example.test", area);
    click("Send verification code", area);
    await area.findByRole("heading", { name: "Enter your verification code" });
    text("Verification code", "123456", area);
    click("Verify code", area);
    expect(await area.findByText("Verified")).toBeInTheDocument();
    const slotRoot = `${apiRoot}/identity-mutations/${id}/slots/${slot.id}/email`;
    await request(index * 2, `${slotRoot}/challenges`, {
      csrf: project.csrf,
      email: "owl@example.test",
      method: "otp",
      lang: "en",
    });
    await request(index * 2 + 1, `${slotRoot}/otp/verify`, {
      csrf: project.csrf,
      challenge_id: challenge,
      code: "123456",
    });
  }
  expect(confirm).toBeEnabled();
  click("Complete verification");
  expect(await screen.findByRole("heading", { name: "Verification complete" })).toHaveFocus();
  expect(screen.getByText(/Identity ownership hasn’t changed yet/)).toBeInTheDocument();
  await request(4, `${apiRoot}/identity-mutations/${id}/confirm`, { csrf: project.csrf });
  expect(replace).not.toHaveBeenCalled();
});

test("switches locale on an OTP step without clearing its code, challenge, or active error", async () => {
  json({ challenge_id: challenge, expires_at: activeUntil() }, 202);
  json({ code: "unauthorized", message: "private proof information", request_id: "sample" }, 401);
  showLogin();
  text("Email address", "owl@example.test");
  click("Send verification code");
  await screen.findByRole("heading", { name: "Enter your verification code" });
  text("Verification code", "123456");
  click("Verify code");
  expect(await screen.findByRole("alert")).toHaveTextContent("That code is invalid or expired");

  fireEvent.change(screen.getByRole("combobox", { name: "Language" }), {
    target: { value: "zh-CN" },
  });
  expect(document.documentElement.lang).toBe("zh-CN");
  expect(document.title).toBe("OwlAuth 托管认证");
  expect(screen.getByLabelText("验证码")).toHaveValue("123456");
  expect(screen.getByRole("alert")).toHaveTextContent("验证码无效或已过期");
  expect(screen.getByRole("button", { name: /重新发送验证码/u })).toBeDisabled();
  expect(screen.queryByText(/private proof information/u)).not.toBeInTheDocument();

  fireEvent.change(screen.getByRole("combobox", { name: "语言" }), { target: { value: "en" } });
  expect(document.documentElement.lang).toBe("en");
  expect(document.title).toBe("OwlAuth Hosted Authentication");
  expect(screen.getByLabelText("Verification code")).toHaveValue("123456");
  expect(screen.getByRole("alert")).toHaveTextContent("That code is invalid or expired");
  expect(fetchMock).toHaveBeenCalledTimes(2);
});

test("a stale identity mutation sends the user to the original sender for a new link", async () => {
  const mutation: MutationBootstrap = {
    ...project,
    intent_id: id,
    kind: "link",
    status: "pending",
    expires_at: activeUntil(),
    providers: [],
    email_proof_modes: [],
    slots: [{ id: secondSlot, purpose: "new_identity", verified: true }],
  };
  json({ code: "unauthorized", message: "private diagnostic", request_id: "sample" }, 401);
  render(<App bootstrap={{ flow: "identity-mutation", data: mutation }} />);
  click("Complete verification");
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Ask the person who sent the request for a new link",
  );
  fireEvent.change(screen.getByRole("combobox", { name: "Language" }), {
    target: { value: "zh-CN" },
  });
  expect(screen.getByRole("alert")).toHaveTextContent("请联系请求发送方获取新链接");
  expect(screen.queryByText(/private diagnostic/u)).not.toBeInTheDocument();
  expect(fetchMock).toHaveBeenCalledTimes(1);
});

test("renders Google and blocks incompatible login methods during and after an email challenge", async () => {
  let finish: (response: Response) => void = () => undefined;
  fetchMock.mockReturnValueOnce(
    new Promise((resolve) => {
      finish = resolve;
    }),
  );
  showLogin({
    providers: [{ key: "work", kind: "oidc", brand: "google", display_name: "Work Google" }],
  });
  const google = screen.getByRole("button", { name: "Continue with Work Google" });
  expect(
    Array.from(google.querySelectorAll("path[fill]")).map((path) => path.getAttribute("fill")),
  ).toEqual(["#EA4335", "#4285F4", "#FBBC05", "#34A853"]);
  text("Email address", "owl@example.test");
  click("Send verification code");
  expect(google).toBeDisabled();
  const reuse = screen.getByRole("button", { name: "Continue with your existing session" });
  expect(reuse).toBeDisabled();
  fireEvent.click(google);
  fireEvent.click(reuse);
  expect(fetchMock).toHaveBeenCalledTimes(1);
  finish(Response.json({ challenge_id: challenge, expires_at: activeUntil() }, { status: 202 }));
  await screen.findByRole("heading", { name: "Enter your verification code" });
  click("Use a different email");
  expect(google).not.toBeInTheDocument();
  expect(reuse).not.toBeInTheDocument();
  expect(screen.getByText(/return to the app and start a new sign-in/u)).toBeVisible();
  const alternative = screen.getByRole("radio", { name: "Sign-in link" });
  fireEvent.click(alternative);
  expect(alternative).toBeChecked();
  expect(screen.getByText(/return to the app and start a new sign-in/u)).toBeVisible();
  expect(screen.getByRole("button", { name: /Send sign-in link/u })).toBeDisabled();
});

test("shows and starts the Lark branded provider", async () => {
  json({ url: "https://accounts.larksuite.com/open-apis/authen/v1/authorize" });
  showLogin({ providers: [{ key: "lark", kind: "feishu", brand: "lark", display_name: "Lark" }] });
  const lark = screen.getByRole("button", { name: "Continue with Lark" });
  expect(lark.querySelector("svg[aria-hidden=true] path[fill='#3370FF']")).toBeInTheDocument();
  fireEvent.click(lark);
  await waitFor(() => {
    expect(replace).toHaveBeenCalledExactlyOnceWith(
      new URL("https://accounts.larksuite.com/open-apis/authen/v1/authorize"),
    );
  });
  await request(0, `${interactionRoot}/provider`, { csrf: project.csrf, provider_key: "lark" });
});

test("uses a verified Arabic hint, sets RTL, localizes submitted email, and keeps the language switch when attribution is hidden", async () => {
  json({ challenge_id: challenge, expires_at: activeUntil() }, 202);
  showLogin({ ui_locale: "ar", presentation: { ...defaultPresentation, show_powered_by: false } });
  expect(document.documentElement).toHaveAttribute("dir", "rtl");
  expect(document.documentElement).toHaveAttribute("lang", "ar");
  expect(screen.queryByText(/الحماية بواسطة/u)).not.toBeInTheDocument();
  expect(within(screen.getByRole("combobox")).getAllByRole("option")).toHaveLength(10);
  const email = screen.getByRole("textbox", { name: "عنوان البريد الإلكتروني" });
  expect(email).toHaveAttribute("dir", "ltr");
  fireEvent.change(email, { target: { value: "user@example.com" } });
  click("إرسال رمز التحقق");
  const code = await screen.findByRole("textbox", { name: "رمز التحقق" });
  await request(0, `${interactionRoot}/email/challenges`, {
    csrf: project.csrf,
    method: "otp",
    email: "user@example.com",
    lang: "ar",
  });
  fireEvent.paste(code, { clipboardData: { getData: () => "\u2066123456\u2069" } });
  expect(code).toHaveValue("123456");
});

test("keeps Hosted query parameters and does not touch the Console locale preference", () => {
  window.history.replaceState({ keep: true }, "", "/auth/?keep=1&lang=ja-JP&keep=2#section");
  const storage = vi.spyOn(window, "localStorage", "get");
  showLogin({ ui_locale: "en" });
  const select = screen.getByRole("combobox", { name: "言語" });
  expect(select).toHaveValue("ja");
  expect(window.location.search).toBe("?keep=1&lang=ja-JP&keep=2");
  fireEvent.change(select, { target: { value: "ar" } });
  expect(window.location.search).toBe("?keep=1&lang=ar&keep=2");
  expect(window.location.hash).toBe("#section");
  expect(window.history.state).toEqual({ keep: true });
  expect(screen.getByRole("combobox", { name: "اللغة" })).toHaveValue("ar");
  expect(storage).not.toHaveBeenCalled();
});
