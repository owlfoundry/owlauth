import { OwlAuthError } from "./errors.js";
import type {
  BrowserLogoutOptions, ClientConfig, CurrentUser, HostedNavigation, JwksDocument, PendingLogin,
  PublicApplicationConfig, PublicProvider, SessionGrant, SessionTokens, StartLoginOptions, ValidatedCallback,
} from "./types.js";

const MAX_BODY = 1024 * 1024;
const utf8 = new TextEncoder();
const inspect = Symbol.for("nodejs.util.inspect.custom");
const unsafeUrl = /[\s\\\u0000-\u001f\u007f#]/u;

// Keep sensitive values off the enumerable object without hiding explicit JSON conversion.
function record<T extends object>(value: T, ...secrets: (keyof T)[]): T {
  const visible = { ...value };
  const properties: PropertyDescriptorMap = {};
  const preview = { ...value } as Record<keyof T, unknown>;
  for (const field of secrets) {
    delete visible[field];
    properties[String(field)] = { get: () => value[field] };
    preview[field] = "[redacted]";
  }
  return Object.freeze(Object.defineProperties(visible, {
    ...properties,
    toJSON: { value: () => ({ ...value }) },
    [inspect]: { value: () => ({ ...preview }) },
  }));
}

function absoluteUrl(value: string, error: OwlAuthError): URL {
  const authority = /^https?:\/\/([^/?#]+)/iu.exec(value)?.[1];
  if (unsafeUrl.test(value) || !authority || authority.includes("@")) throw error;
  let url: URL;
  try { url = new URL(value); } catch { throw error; }
  if (url.username || url.password || url.port === "0") throw error;
  return url;
}

function secureUrl(value: string, allowInsecure: boolean, error: OwlAuthError): URL {
  const url = absoluteUrl(value, error);
  if (url.protocol !== "https:" &&
      !(allowInsecure && /^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]+)?(?:[/?]|$)/iu.test(value))) throw error;
  return url;
}

function base64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}

function nonce(): string {
  return base64url(globalThis.crypto.getRandomValues(new Uint8Array(32)));
}

/** Compute the S256 challenge for a PKCE verifier. */
export async function pkceChallenge(verifier: string): Promise<string> {
  return base64url(new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", utf8.encode(verifier))));
}

function stateMatches(expected: string, actual: string): boolean {
  const a = utf8.encode(expected);
  const b = utf8.encode(actual);
  if (a.length !== b.length) return false;
  // Web Crypto has no timing-safe equality primitive; do not exit early on byte differences.
  let difference = 0;
  for (let i = 0; i < a.length; i++) difference |= a[i]! ^ b[i]!;
  return difference === 0;
}

/** Validate an absolute callback URL or a query supplied by the application. */
export function validateCallback(
  callback: string,
  pending: Pick<PendingLogin, "redirect_uri" | "state">,
): ValidatedCallback {
  const invalid = new OwlAuthError("invalid_callback", "Invalid login callback");
  if (unsafeUrl.test(callback)) throw invalid;
  let query: URLSearchParams;
  if (callback.startsWith("?") || /^[^:/?=]+=/u.test(callback)) {
    query = new URLSearchParams(callback);
  } else {
    const actual = absoluteUrl(callback, invalid);
    const expected = absoluteUrl(pending.redirect_uri, invalid);
    if (actual.origin !== expected.origin || actual.pathname !== expected.pathname) throw invalid;
    query = actual.searchParams;
  }
  const states = query.getAll("state");
  const codes = query.getAll("handoff_code");
  if (states.length !== 1 || !states[0] || codes.length > 1) throw invalid;
  if (!stateMatches(pending.state, states[0])) {
    throw new OwlAuthError("state_mismatch", "Login callback state does not match");
  }
  if (codes[0]) return record({ handoff_code: codes[0] }, "handoff_code");
  const errors = query.getAll("error");
  if (codes.length === 0 && errors.length === 1 && errors[0]) {
    throw new OwlAuthError("callback_error", "Login callback reported an error");
  }
  throw invalid;
}

type Guard<T> = (value: unknown) => value is T;
type WireRecord = Record<string, unknown>;
const string: Guard<string> = (v): v is string => typeof v === "string";
const integer: Guard<number> = (v): v is number => Number.isSafeInteger(v);
const uint32: Guard<number> = (v): v is number => integer(v) && v >= 0 && v <= 0xffffffff;
const object: Guard<WireRecord> = (v): v is WireRecord => v !== null && typeof v === "object" && !Array.isArray(v);
const nullableString: Guard<string | null> = (v): v is string | null => v === null || string(v);
const optionalNullableString: Guard<string | null | undefined> =
  (v): v is string | null | undefined => v === undefined || v === null || string(v);
const literal = <T extends string>(...values: T[]): Guard<T> =>
  (v): v is T => string(v) && values.some((value) => value === v);
const list = <T>(item: Guard<T>): Guard<T[]> => (v): v is T[] => Array.isArray(v) && v.every(item);
const shape = <T>(fields: { [K in keyof T]-?: Guard<T[K]> }): Guard<T> =>
  (v): v is T => object(v) && Object.entries<Guard<unknown>>(fields).every(([key, valid]) => valid(v[key]));

const configShape = shape<PublicApplicationConfig>({
  project_id: string, application_id: string, application_name: string,
  providers: list(shape<PublicProvider>({
    key: string, display_name: string, kind: literal("github", "oidc", "feishu"), brand: optionalNullableString,
  })),
  email_proof_modes: list(literal("otp", "magic_link")),
});
const jwksShape = shape<JwksDocument>({
  keys: list(shape({ kty: string, crv: string, alg: string, use: string, kid: string, x: string })),
});
const hostedShape = shape<HostedNavigation>({ hosted_url: string, expires_at: string });
const tokenShape = shape<SessionTokens>({
  access_token: string, refresh_token: string, token_type: string, expires_in: uint32,
  session_expires_at: string,
});
function grantShape(value: unknown): value is SessionTokens & { idle_renewal_available?: boolean | null } {
  return object(value) && (value.idle_renewal_available == null ||
    typeof value.idle_renewal_available === "boolean") && tokenShape(value);
}

function tokenRecord(t: SessionTokens): SessionTokens {
  return record({
    access_token: t.access_token, refresh_token: t.refresh_token, token_type: t.token_type,
    expires_in: t.expires_in, session_expires_at: t.session_expires_at,
  }, "access_token", "refresh_token");
}

const userShape = shape<CurrentUser>({
  project_id: string, application_id: string, user_id: string,
  projection: shape({ user_id: string, revision: integer, display_name: nullableString,
    picture_url: nullableString, locale: nullableString, verified_email: nullableString }),
  authenticated_at: string, session_expires_at: string,
});
const errorShape = shape<{code: string; message: string; request_id: string}>({
  code: string, message: string, request_id: string,
});

function sanitize(text: string, secrets: string[]): string {
  if (secrets.some((secret) => secret && text.includes(secret))) return "[redacted]";
  return Array.from(text.replace(/[\u0000-\u001f\u007f]/gu, " ")).slice(0, 256).join("");
}

function discard(response: Response): void {
  void response.body?.cancel().catch(() => {});
}

async function readJson(response: Response): Promise<unknown> {
  if (!response.body) return undefined;
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let size = 0;
  const chunks: Uint8Array[] = [];
  try {
    while (true) {
      const part = await reader.read();
      if (part.done) break;
      size += part.value.byteLength;
      if (size > MAX_BODY) {
        void reader.cancel().catch(() => {});
        throw new OwlAuthError("response_too_large", "Runtime response is too large", response.status);
      }
      chunks.push(part.value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  try { return JSON.parse(decoder.decode(bytes)) as unknown; } catch { return undefined; }
}

/** Storage-free Project Auth Runtime client. */
export class Client {
  readonly #base: URL;
  readonly #project: string;
  readonly #projectId: string;
  readonly #application: string;
  readonly #publishableKey: string;
  readonly #allowInsecure: boolean;
  readonly #timeout: number;
  readonly #fetch: typeof globalThis.fetch;

  constructor(config: ClientConfig) {
    const invalid = new OwlAuthError("invalid_configuration", "Invalid Runtime client configuration");
    this.#allowInsecure = config.allowInsecureHttp ?? false;
    this.#base = secureUrl(config.baseUrl, this.#allowInsecure, invalid);
    const validProject = /^[A-Za-z0-9_-]+$/u.test(config.projectPublicId);
    if (!validProject || !config.applicationId || !config.publishableKey || config.baseUrl.includes("?")) throw invalid;
    this.#projectId = config.projectPublicId;
    this.#project = `/projects/${this.#projectId}`;
    this.#application = config.applicationId;
    this.#publishableKey = config.publishableKey;
    this.#timeout = config.timeoutMs ?? 10_000;
    if (!Number.isFinite(this.#timeout) || this.#timeout <= 0 || this.#timeout > 2_147_483_647) throw invalid;
    this.#fetch = config.fetch ?? globalThis.fetch.bind(globalThis);
  }

  getConfig(): Promise<PublicApplicationConfig> {
    const query = new URLSearchParams({ application_id: this.#application });
    return this.#request(`${this.#auth("config")}?${query}`, 200, this.#bound(configShape));
  }

  getJwks(): Promise<JwksDocument> {
    return this.#request(`${this.#project}/.well-known/jwks.json`, 200, jwksShape);
  }

  async startLogin(redirectUri: string, options: StartLoginOptions = {}): Promise<PendingLogin> {
    this.#redirect(redirectUri);
    const state = nonce();
    const pkce_verifier = nonce();
    const result = await this.#request(this.#auth("login/start"), 201, hostedShape, {
      application_id: this.#application, publishable_key: this.#publishableKey,
      redirect_uri: redirectUri, pkce_challenge: await pkceChallenge(pkce_verifier), state,
      ...(options.ui_locale === undefined ? {} : { ui_locale: options.ui_locale }),
      ...(options.provider_key === undefined ? {} : { provider_key: options.provider_key }),
    });
    return record({ ...this.#navigation(result), redirect_uri: redirectUri, state, pkce_verifier },
      "hosted_url", "pkce_verifier", "state");
  }

  async exchangeHandoff(handoffCode: string, pkceVerifier: string): Promise<SessionTokens> {
    return this.#tokens("handoff/exchange", { handoff_code: handoffCode, pkce_verifier: pkceVerifier });
  }

  async completeLogin(callback: string, pending: PendingLogin): Promise<SessionTokens> {
    return this.exchangeHandoff(validateCallback(callback, pending).handoff_code, pending.pkce_verifier);
  }

  exchangeHandoffGrant(handoffCode: string, pkceVerifier: string): Promise<SessionGrant> {
    return this.#grant("handoff/exchange", { handoff_code: handoffCode, pkce_verifier: pkceVerifier });
  }

  async completeLoginGrant(callback: string, pending: PendingLogin): Promise<SessionGrant> {
    return this.exchangeHandoffGrant(validateCallback(callback, pending).handoff_code, pending.pkce_verifier);
  }

  /** Rotate tokens without extending the session deadline. */
  refresh(refreshToken: string): Promise<SessionTokens> {
    return this.#tokens("sessions/refresh", { refresh_token: refreshToken });
  }

  refreshGrant(refreshToken: string): Promise<SessionGrant> {
    return this.#grant("sessions/refresh", { refresh_token: refreshToken });
  }

  /** Rotate tokens and extend an eligible session. Serialize with refresh. */
  renew(refreshToken: string): Promise<SessionGrant> {
    return this.#grant("sessions/renew", { refresh_token: refreshToken });
  }

  currentUser(accessToken: string): Promise<CurrentUser> {
    return this.#request(this.#auth("users/me"), 200, this.#bound(userShape), undefined, accessToken);
  }

  logout(accessToken: string): Promise<void> {
    return this.#request(this.#auth("sessions/logout"), 204, (v): v is void => v === undefined, undefined, accessToken);
  }

  async prepareBrowserLogout(accessToken: string, redirectUri: string, options: BrowserLogoutOptions = {}): Promise<HostedNavigation> {
    this.#redirect(redirectUri);
    const result = await this.#request(this.#auth("browser-logout/prepare"), 201, hostedShape,
      { redirect_uri: redirectUri, ...(options.ui_locale === undefined ? {} : { ui_locale: options.ui_locale }) }, accessToken);
    return record(this.#navigation(result), "hosted_url");
  }

  #auth(suffix: string): string { return `/v1${this.#project}/auth/${suffix}`; }

  #bound<T extends { project_id: string; application_id: string }>(valid: Guard<T>): Guard<T> {
    return (value): value is T => valid(value) &&
      value.project_id === this.#projectId && value.application_id === this.#application;
  }

  #redirect(uri: string): void {
    const invalid = new OwlAuthError("invalid_configuration", "Invalid application redirect URI");
    const url = secureUrl(uri, this.#allowInsecure && this.#base.protocol === "http:", invalid);
    if (url.searchParams.has("handoff_code") || url.searchParams.has("state")) throw invalid;
  }

  #navigation(value: HostedNavigation): HostedNavigation {
    const invalid = new OwlAuthError("invalid_response", "Invalid Runtime hosted URL", 201);
    const url = secureUrl(value.hosted_url, this.#allowInsecure, invalid);
    if (url.origin !== this.#base.origin) throw invalid;
    return { hosted_url: value.hosted_url, expires_at: value.expires_at };
  }

  async #tokens(suffix: string, credentials: Record<string, string>): Promise<SessionTokens> {
    const t = await this.#request(this.#auth(suffix), 200, tokenShape,
      { application_id: this.#application, ...credentials });
    return tokenRecord(t);
  }

  async #grant(suffix: string, credentials: Record<string, string>): Promise<SessionGrant> {
    const result = await this.#request(this.#auth(suffix), 200, grantShape,
      { application_id: this.#application, ...credentials });
    return { tokens: tokenRecord(result), idle_renewal_available: result.idle_renewal_available ?? false };
  }

  async #request<T>(path: string, expected: number, valid: Guard<T>,
    body?: Record<string, string>, bearer?: string): Promise<T> {
    const url = `${this.#base.origin}${this.#base.pathname.replace(/\/+$/u, "")}${path}`;
    const headers: Record<string, string> = { accept: "application/json" };
    if (body) headers["content-type"] = "application/json";
    if (bearer !== undefined) headers.authorization = `Bearer ${bearer}`;
    const controller = new AbortController();
    const timeout = new OwlAuthError("timeout", "Runtime request timed out");
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      return await Promise.race([
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => { reject(timeout); controller.abort(); }, this.#timeout);
        }),
        (async () => {
          const response = await this.#fetch(url, {
            method: body || expected === 204 ? "POST" : "GET", headers,
            redirect: "manual", credentials: "omit", signal: controller.signal,
            ...(body ? { body: JSON.stringify(body) } : {}),
          });
          const status = response.status;
          if (response.redirected || response.type === "opaqueredirect" || (status >= 300 && status < 400)) {
            discard(response);
            throw new OwlAuthError("redirect_rejected", "Runtime API redirect rejected", status || null);
          }
          const value = await readJson(response);
          if (status === expected && valid(value)) return value;
          if (status >= 200 && status < 300) {
            throw new OwlAuthError("invalid_response", "Invalid Runtime response", status);
          }
          if (errorShape(value) && value.code && value.message && value.request_id) {
            const secrets = [bearer, body?.refresh_token, body?.pkce_verifier, body?.handoff_code, body?.state]
              .filter((v): v is string => v !== undefined);
            throw new OwlAuthError(sanitize(value.code, secrets), sanitize(value.message, secrets), status,
              sanitize(value.request_id, secrets));
          }
          throw new OwlAuthError("http_error", "Runtime request failed", status);
        })(),
      ]);
    } catch (error) {
      if (error instanceof OwlAuthError) throw error;
      throw new OwlAuthError("network_error", "Runtime request failed to reach the service");
    } finally { clearTimeout(timer); }
  }
}
