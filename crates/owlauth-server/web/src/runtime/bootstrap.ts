import type { components } from "../generated/runtime-openapi";

import { readConfiguredBase } from "../shared/configured-base";
import { queryLocale, SUPPORTED_LOCALES } from "../shared/i18n/locale";

type Schemas = components["schemas"];
export type InteractionBootstrap = Schemas["InteractionBootstrap"];
export type BrowserLogoutBootstrap = Schemas["BrowserLogoutBootstrap"];
export type MutationBootstrap = Schemas["MutationBootstrap"];
export type HostedPresentation = Schemas["HostedPresentation"];
export const defaultPresentation: HostedPresentation = {
  accent_theme: "teal",
  color_scheme: "system",
  surface_style: "grid",
  show_powered_by: true,
  default_locale: "en",
};

interface MagicFields {
  project_public_id: string;
  project_name: string;
  action: string;
  csrf: string;
  challenge_id: string;
  transferToken: string | null;
  presentation: HostedPresentation;
  ui_locale?: Schemas["HostedLocale"] | null | undefined;
}

export type MagicBootstrap = MagicFields &
  ({ mutation: false; after: null } | { mutation: true; after: string });

export type RuntimeBootstrap =
  | { flow: "interaction"; data: InteractionBootstrap }
  | { flow: "browser-logout"; data: BrowserLogoutBootstrap }
  | { flow: "identity-mutation"; data: MutationBootstrap }
  | { flow: "email-magic" | "identity-mutation-magic"; data: MagicBootstrap }
  | {
      flow: "error";
      presentation: HostedPresentation;
      code: "invalid" | "unavailable" | "ended";
      ui_locale?: Schemas["HostedLocale"];
    }
  | { flow: "invalid" | null };

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isBoundedText(value: unknown, max = 512): value is string {
  return typeof value === "string" && value.trim() !== "" && value.length <= max;
}

export function isUuid(value: unknown): value is string {
  return typeof value === "string" && /^[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}$/iu.test(value);
}

export function isTimestamp(value: unknown): value is string {
  return isBoundedText(value, 64) && Number.isFinite(Date.parse(value));
}

function oneOf<const T extends string>(value: unknown, ...choices: T[]): value is T {
  return choices.some((choice) => choice === value);
}

function boundedArray<T>(
  value: unknown,
  max: number,
  validate: (item: unknown) => item is T,
): value is T[] {
  return Array.isArray(value) && value.length <= max && value.every(validate);
}

function isProvider(value: unknown): value is Schemas["PublicProvider"] {
  return (
    isRecord(value) &&
    isBoundedText(value["key"], 128) &&
    isBoundedText(value["display_name"]) &&
    oneOf(value["kind"], "github", "oidc", "feishu") &&
    (value["brand"] === undefined || value["brand"] === null || isBoundedText(value["brand"], 128))
  );
}

function isEmailMode(value: unknown): value is Schemas["EmailProofMode"] {
  return oneOf(value, "otp", "magic_link");
}

function isLastUsedMethod(value: unknown): value is Schemas["LastUsedMethod"] {
  if (!isRecord(value)) return false;
  return (
    (value["kind"] === "provider" &&
      typeof value["provider_key"] === "string" &&
      /^[A-Za-z0-9_-]{1,64}$/u.test(value["provider_key"]) &&
      value["email_mode"] == null) ||
    (value["kind"] === "email" && isEmailMode(value["email_mode"]) && value["provider_key"] == null)
  );
}

export function isSlot(value: unknown): value is Schemas["MutationSlot"] {
  return (
    isRecord(value) &&
    isUuid(value["id"]) &&
    oneOf(value["purpose"], "existing_identity", "new_identity") &&
    typeof value["verified"] === "boolean"
  );
}

function isPresentation(value: unknown): value is HostedPresentation {
  return (
    isRecord(value) &&
    oneOf(value["accent_theme"], "teal", "neutral", "blue", "indigo", "emerald", "amber", "rose") &&
    oneOf(value["color_scheme"], "system", "light", "dark") &&
    oneOf(value["surface_style"], "grid", "plain") &&
    typeof value["show_powered_by"] === "boolean" &&
    oneOf(value["default_locale"], ...SUPPORTED_LOCALES)
  );
}

function common(value: Record<string, unknown>): boolean {
  return (
    isPresentation(value["presentation"]) &&
    (value["ui_locale"] == null || oneOf(value["ui_locale"], ...SUPPORTED_LOCALES)) &&
    isBoundedText(value["project_name"]) &&
    isBoundedText(value["project_public_id"], 128) &&
    /^[\w-]+$/u.test(value["project_public_id"]) &&
    isBoundedText(value["csrf"], 512)
  );
}

function methodLists(value: Record<string, unknown>): boolean {
  return (
    boundedArray(value["providers"], 256, isProvider) &&
    boundedArray(value["email_proof_modes"], 2, isEmailMode)
  );
}

function isInteraction(value: Record<string, unknown>): value is InteractionBootstrap {
  return (
    common(value) &&
    methodLists(value) &&
    isTimestamp(value["expires_at"]) &&
    isUuid(value["interaction_id"]) &&
    isBoundedText(value["application_id"], 128) &&
    isBoundedText(value["application_name"]) &&
    oneOf(value["status"], "started", "verified", "consumed", "cancelled") &&
    (value["selected_provider_key"] == null ||
      isBoundedText(value["selected_provider_key"], 128)) &&
    (value["last_used_method"] == null || isLastUsedMethod(value["last_used_method"])) &&
    typeof value["session_reuse_available"] === "boolean"
  );
}

function isLogout(value: Record<string, unknown>): value is BrowserLogoutBootstrap {
  return common(value) && isUuid(value["preparation_id"]) && isTimestamp(value["expires_at"]);
}

function isMutation(value: Record<string, unknown>): value is MutationBootstrap {
  const slots = value["slots"];
  return (
    common(value) &&
    methodLists(value) &&
    isTimestamp(value["expires_at"]) &&
    isUuid(value["intent_id"]) &&
    oneOf(value["kind"], "link", "unlink", "merge") &&
    oneOf(value["status"], "pending", "confirmed", "cancelled") &&
    boundedArray(slots, 2, isSlot) &&
    slots.length > 0 &&
    new Set(slots.map((slot) => slot.id)).size === slots.length
  );
}

function isMagic(
  value: Record<string, unknown>,
  mutation: boolean,
): value is Omit<MagicBootstrap, "transferToken"> {
  return (
    common(value) &&
    value["mutation"] === mutation &&
    isBoundedText(value["action"], 4096) &&
    isUuid(value["challenge_id"]) &&
    (mutation ? isBoundedText(value["after"], 4096) : value["after"] === null)
  );
}

function consumeMeta(documentRoot: Document, name: string): string | null {
  const tags = documentRoot.head.querySelectorAll<HTMLMetaElement>(`meta[name="${name}"]`);
  const value = tags.length === 1 ? (tags[0]?.content ?? null) : null;
  tags.forEach((tag) => {
    tag.remove();
  });
  return value;
}

export function scrubTerminalLocation(documentRoot: Document = document, browser: Window = window) {
  let base = "/";
  try {
    base = readConfiguredBase("runtime", documentRoot);
  } catch {
    // The root hosted path is safe even when a response has no usable configured base.
  }
  const locale = queryLocale(browser.location.search);
  browser.history.replaceState(
    browser.history.state,
    "",
    `${base}auth/${locale ? `?lang=${locale}` : ""}`,
  );
}

/** Consume the one-time page inputs before React schedules any rendering. */
export function consumeBootstrap(
  documentRoot: Document = document,
  browser: Window = window,
): RuntimeBootstrap {
  const flow = consumeMeta(documentRoot, "owlauth-runtime-flow");
  const raw = consumeMeta(documentRoot, "owlauth-runtime-bootstrap");
  const magic = flow === "email-magic" || flow === "identity-mutation-magic";
  let transferToken: string | null = null;
  if (flow === "error") {
    scrubTerminalLocation(documentRoot, browser);
  } else if (magic && browser.location.hash !== "") {
    const token = browser.location.hash.slice(1);
    browser.history.replaceState(
      browser.history.state,
      "",
      browser.location.pathname + browser.location.search,
    );
    // Runtime generates a 32-byte URL-safe base64 token without padding.
    if (/^[A-Za-z0-9_-]{43}$/u.test(token)) transferToken = token;
  }
  if (flow === null && raw === null) return { flow: null };
  if (raw === null || raw.length > 262_144) return { flow: "invalid" };

  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    return { flow: "invalid" };
  }
  if (isRecord(data)) {
    if (flow === "error" && oneOf(data["code"], "invalid", "unavailable", "ended"))
      return {
        flow,
        code: data["code"],
        ...(data["code"] === "ended" && oneOf(data["ui_locale"], ...SUPPORTED_LOCALES)
          ? { ui_locale: data["ui_locale"] }
          : {}),
        presentation: isPresentation(data["presentation"])
          ? data["presentation"]
          : defaultPresentation,
      };
    if (flow === "interaction" && isInteraction(data)) return { flow, data };
    if (flow === "browser-logout" && isLogout(data)) return { flow, data };
    if (flow === "identity-mutation" && isMutation(data)) return { flow, data };
    if (magic && isMagic(data, flow === "identity-mutation-magic")) {
      const fields = {
        project_public_id: data.project_public_id,
        project_name: data.project_name,
        action: data.action,
        csrf: data.csrf,
        challenge_id: data.challenge_id,
        transferToken,
        presentation: data.presentation,
        ui_locale: data.ui_locale,
      };
      if (data.mutation && data.after !== null) {
        return { flow, data: { ...fields, mutation: true, after: data.after } };
      }
      return { flow, data: { ...fields, mutation: false, after: null } };
    }
  }
  return { flow: "invalid" };
}
