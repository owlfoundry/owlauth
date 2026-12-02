import createClient from "openapi-fetch";

import type { components, paths } from "../../generated/control-openapi";
import { assertSameOriginPlaneUrl, readConfiguredBase } from "../../shared/configured-base";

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

export const verificationFailure = "The API key could not be verified.";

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
      throw new Error(verificationFailure);
    }
    return { session, system };
  } catch {
    session.dispose();
    throw new Error(verificationFailure);
  }
}

interface Result<T = unknown> {
  readonly response: Response;
  readonly data?: T | undefined;
  readonly error?: unknown;
}

function problemCode(body: unknown): string | undefined {
  if (typeof body !== "object" || body === null || !("code" in body)) return undefined;
  return typeof body.code === "string" && /^[a-z0-9_]{1,64}$/u.test(body.code)
    ? body.code
    : undefined;
}

export class ControlRequestError extends Error {
  readonly code: string | undefined;
  readonly status: number;

  constructor(status: number, problem?: unknown) {
    const code = problemCode(problem);
    super(status === 401 ? verificationFailure : errorMessage(status, code));
    this.name = "ControlRequestError";
    this.code = code;
    this.status = status;
  }
}

function errorMessage(status: number, code?: string): string {
  if (code === "one_time_inputs_changed")
    return "The previous one-time request may have succeeded. Restore the previous inputs to retry that exact request, or close and check the resource list before starting another request.";
  if (code === "not_replayable" || code === "idempotency_not_replayable")
    return "The request conflicts with the current state. If the operation succeeded earlier, the one-time value cannot be shown again. Check the resource list before issuing another request.";
  if (code === "operation_in_progress")
    return "The previous request is still in progress. Refresh before submitting again.";
  if (status === 409)
    return "The request conflicts with the current state. Refresh the resource and review the change before trying again.";
  if (status === 404) return "This resource was not found or is no longer available.";
  if (status === 400 || status === 422)
    return "The server rejected the request. Review the fields and try again.";
  if (status === 403)
    return "This operation is unavailable for the current deployment or resource.";
  if (status === 429) return "Too many requests. Wait before trying again.";
  return "The Control request could not be completed.";
}

export function describeError(error: unknown): string {
  return error instanceof ControlRequestError
    ? error.message
    : "The Control request could not be completed. Check connectivity and the current resource state before retrying a change.";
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
