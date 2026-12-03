import createClient from "openapi-fetch";

import type { components, paths } from "../../generated/control-openapi";
import { assertSameOriginPlaneUrl, readConfiguredBase } from "../../shared/configured-base";

import { ControlRequestError } from "./errors";

export type Schema<Name extends keyof components["schemas"]> = components["schemas"][Name];
export type ControlApi = ReturnType<typeof createClient<paths>>;

export interface ControlSession {
  readonly api: ControlApi;
  dispose(): void;
}

interface ClientOptions {
  readonly onUnauthorized?: () => void;
  readonly fetcher?: (request: Request) => Promise<Response>;
  readonly signal?: AbortSignal;
}

export function createControlClient(
  operatorKey: string,
  options: ClientOptions = {},
): ControlSession {
  const base = readConfiguredBase("control");
  const baseUrl = assertSameOriginPlaneUrl(base, base).href;
  let activeKey = operatorKey;
  const lifetime = new AbortController();
  const fetcher = options.fetcher ?? ((request: Request) => window.fetch(request));
  function dispose() {
    activeKey = "";
    options.signal?.removeEventListener("abort", dispose);
    lifetime.abort();
  }
  if (options.signal?.aborted) dispose();
  else options.signal?.addEventListener("abort", dispose, { once: true });
  const api = createClient<paths>({
    baseUrl,
    mode: "cors",
    credentials: "omit",
    redirect: "error",
    async fetch(request) {
      const signal = AbortSignal.any([request.signal, lifetime.signal]);
      signal.throwIfAborted();
      const url = assertSameOriginPlaneUrl(request.url, base);
      const headers = new Headers(request.headers);
      headers.delete("Authorization");
      if (url.pathname.startsWith(`${base}v1/`))
        headers.set("Authorization", `Bearer ${activeKey}`);
      else if (
        ![`${base}.well-known/owlauth`, `${base}health`, `${base}ready`].includes(url.pathname)
      ) {
        throw new TypeError("Request is outside the Control API");
      }
      const response = await fetcher(
        new Request(request, {
          headers,
          signal,
          mode: "cors",
          credentials: "omit",
          redirect: "error",
          cache: "no-store",
        }),
      );
      if (response.status === 401 && !signal.aborted) {
        dispose();
        options.onUnauthorized?.();
        throw new ControlRequestError(401);
      }
      signal.throwIfAborted();
      return response;
    },
  });
  return { api, dispose };
}

export async function verifyControlKey(operatorKey: string, options: ClientOptions = {}) {
  const session = createControlClient(operatorKey, options);
  try {
    const system = await read(session.api.GET("/v1/system"));
    if (
      typeof system.deployment_id !== "string" ||
      !system.deployment_id ||
      typeof system.api_version !== "string" ||
      !system.api_version ||
      !Array.isArray(system.capabilities) ||
      !system.capabilities.every((capability) => typeof capability === "string")
    ) {
      throw new ControlRequestError(401);
    }
    return { session, system };
  } catch {
    session.dispose();
    throw new ControlRequestError(401);
  }
}

interface Result<T = unknown> {
  readonly response: Response;
  readonly data?: T | undefined;
  readonly error?: unknown;
}

export async function read<T>(pending: Promise<Result<T>>): Promise<T> {
  const { data, error, response } = await pending;
  if (response.ok && data !== undefined) return data;
  throw new ControlRequestError(response.status, error);
}

export async function write(pending: Promise<Result>): Promise<void> {
  const { error, response } = await pending;
  if (!response.ok) throw new ControlRequestError(response.status, error);
}

/** One key per request attempt. Reuse it only for the exact same command, never new inputs. */
export class IdempotencyAttempt {
  readonly headers = { "Idempotency-Key": `console_${crypto.randomUUID().replaceAll("-", "")}` };
}

/** Keep a one-time retry tied to its original, non-secret input. Do not silently reissue it. */
export class OneTimeAttempt {
  private previous: { readonly inputs: string; readonly key: IdempotencyAttempt } | undefined;

  needsReview(): boolean {
    return this.previous !== undefined;
  }

  reset(): void {
    this.previous = undefined;
  }

  async run<T>(
    input: object,
    send: (headers: IdempotencyAttempt["headers"]) => Promise<Result<T>>,
  ) {
    const inputs = JSON.stringify(input);
    if (this.previous !== undefined && this.previous.inputs !== inputs)
      throw new ControlRequestError(409, { code: "one_time_inputs_changed" });
    this.previous ??= { inputs, key: new IdempotencyAttempt() };
    try {
      const result = await readOneTime(send(this.previous.key.headers));
      this.reset();
      return result;
    } catch (error) {
      if (error instanceof ControlRequestError && [400, 422].includes(error.status))
        this.previous = undefined;
      throw error;
    }
  }
}

async function readOneTime<T>(pending: Promise<Result<T>>): Promise<T> {
  try {
    return await read(pending);
  } catch (error) {
    if (error instanceof ControlRequestError && error.status === 409) {
      throw new ControlRequestError(409, { code: "idempotency_not_replayable" });
    }
    throw error;
  }
}
