import createClient from "openapi-fetch";

import type { components, paths } from "../generated/runtime-openapi";
import { assertSameOriginPlaneUrl, readConfiguredBase } from "../shared/configured-base";
import { isBoundedText, isRecord, isUuid } from "./bootstrap";
import type { MagicBootstrap } from "./bootstrap";

type Schemas = components["schemas"];

let client: ReturnType<typeof createClient<paths>> | undefined;

export function runtimeClient() {
  if (client !== undefined) return client;
  const base = readConfiguredBase("runtime");
  client = createClient<paths>({
    baseUrl: new URL(base, window.location.origin).href,
    // With no-referrer, same-origin mode can serialize the POST Origin as null.
    mode: "cors",
    credentials: "same-origin",
    redirect: "error",
    headers: { Accept: "application/json" },
    fetch: (request) => {
      assertSameOriginPlaneUrl(request.url, base);
      return fetch(request);
    },
  });
  return client;
}

class RuntimeRequestError extends Error {
  constructor(
    readonly status: number,
    readonly details: Schemas["RuntimeError"] | null,
  ) {
    super(details?.message ?? "Runtime request failed");
  }
}

function runtimeError(value: unknown): Schemas["RuntimeError"] | null {
  if (!isRecord(value)) return null;
  const { code, message, request_id } = value;
  return isBoundedText(code, 64) && isBoundedText(message, 512) && isBoundedText(request_id, 128)
    ? { code, message, request_id }
    : null;
}

export function checkedReply<T>(reply: { data?: T; error?: unknown; response: Response }): T {
  if (reply.response.ok && reply.data != null) return reply.data;
  const mediaType = reply.response.headers.get("Content-Type")?.split(";", 1)[0]?.toLowerCase();
  throw new RuntimeRequestError(
    reply.response.status,
    mediaType === "application/json" ? runtimeError(reply.error) : null,
  );
}

export function requestMessage(error: unknown, fallback: string): string {
  return error instanceof RuntimeRequestError ? (error.details?.message ?? fallback) : fallback;
}

export function hasHttpStatus(error: unknown, ...statuses: number[]): boolean {
  return error instanceof RuntimeRequestError && statuses.includes(error.status);
}

const loopbackHosts = new Set(["localhost", "127.0.0.1", "[::1]"]);
const forbiddenSchemes = new Set(["javascript:", "data:", "blob:", "file:", "about:"]);

export function safeNavigationUrl(
  value: unknown,
  { allowCustomScheme = false }: { allowCustomScheme?: boolean } = {},
): URL | null {
  if (
    !isBoundedText(value, 4096) ||
    value !== value.trim() ||
    value.includes("#") ||
    value.includes("\\") ||
    /[\u0000-\u001f\u007f]/u.test(value)
  ) {
    return null;
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.username || url.password) return null;
  if (url.protocol === "https:" || (url.protocol === "http:" && loopbackHosts.has(url.hostname))) {
    // Refuse parser-repaired network URLs and empty userinfo as well.
    const authority = /^https?:\/\/([^/?]+)/iu.exec(value)?.[1];
    return authority && !authority.includes("@") ? url : null;
  }
  if (
    allowCustomScheme &&
    !forbiddenSchemes.has(url.protocol) &&
    /^[a-z][a-z\d-]*(?:\.[a-z\d][a-z\d-]*)+:$/u.test(url.protocol) &&
    url.host === "" &&
    !value.slice(url.protocol.length).startsWith("//")
  ) {
    return url;
  }
  return null;
}

export const hostedNavigation = {
  replace(url: URL) {
    window.location.replace(url.href);
  },
};

export function navigateToReply(reply: Schemas["NavigationResponse"], allowCustomScheme = false) {
  const url = safeNavigationUrl(reply.url, { allowCustomScheme });
  if (url === null) throw new Error("Invalid destination");
  hostedNavigation.replace(url);
}

const loginMagicRoute =
  "/v1/projects/{project_public_id}/auth/interactions/{interaction}/email/magic/confirm";
const mutationMagicRoute =
  "/v1/projects/{project_public_id}/auth/identity-mutations/{intent}/slots/{slot}/email/magic/confirm";

function magicDestination(data: MagicBootstrap) {
  const base = readConfiguredBase("runtime");
  // The server authors root-relative routes *within* the Runtime plane, even for a mounted plane.
  const prefix = `/v1/projects/${data.project_public_id}/auth/`;
  if (!data.action.startsWith(prefix)) return null;
  const route = data.action.slice(prefix.length);
  const params = { project_public_id: data.project_public_id };
  if (data.mutation) {
    const match = /^identity-mutations\/([^/]+)\/slots\/([^/]+)\/email\/magic\/confirm$/u.exec(
      route,
    );
    const intent = match?.[1];
    const slot = match?.[2];
    if (!isUuid(intent) || !isUuid(slot) || data.after !== `/auth/identity-mutations/${intent}`) {
      return null;
    }
    const after = assertSameOriginPlaneUrl(base + data.after.slice(1), base);
    if (after.pathname !== base + data.after.slice(1)) return null;
    return { kind: "mutation", after, params: { ...params, intent, slot } } as const;
  }
  const interaction = /^interactions\/([^/]+)\/email\/magic\/confirm$/u.exec(route)?.[1];
  if (!isUuid(interaction)) return null;
  return { kind: "login", params: { ...params, interaction } } as const;
}

export async function confirmEmailMagic(data: MagicBootstrap, transferToken: string) {
  const destination = magicDestination(data);
  if (destination === null) throw new Error("Invalid email confirmation route");
  const body = { challenge_id: data.challenge_id, csrf: data.csrf, transfer_token: transferToken };
  if (destination.kind === "mutation") {
    const reply = checkedReply(
      await runtimeClient().POST(mutationMagicRoute, {
        params: { path: destination.params },
        body,
      }),
    );
    if (!reply.slot.verified || reply.slot.id !== destination.params.slot) {
      throw new Error("Email proof was not confirmed");
    }
    hostedNavigation.replace(destination.after);
  } else {
    const reply = checkedReply(
      await runtimeClient().POST(loginMagicRoute, { params: { path: destination.params }, body }),
    );
    navigateToReply(reply, true);
  }
}
