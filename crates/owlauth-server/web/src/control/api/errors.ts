import type { ControlMessageKey } from "../i18n";

function problemCode(body: unknown): string | undefined {
  if (typeof body !== "object" || body === null || !("code" in body)) return undefined;
  return typeof body.code === "string" && /^[a-z0-9_]{1,64}$/u.test(body.code)
    ? body.code
    : undefined;
}

export class ControlRequestError extends Error {
  readonly code: string | undefined;

  constructor(
    readonly status: number,
    problem?: unknown,
  ) {
    super("Control request failed");
    this.name = "ControlRequestError";
    this.code = problemCode(problem);
  }
}

export function controlErrorKey(error: unknown): ControlMessageKey {
  if (!(error instanceof ControlRequestError)) return "requestConnectivity";
  if (error.status === 401) return "verificationFailure";
  switch (error.code) {
    case "one_time_inputs_changed":
      return "oneTimeInputsChanged";
    case "not_replayable":
    case "idempotency_not_replayable":
      return "oneTimeNotReplayable";
    case "operation_in_progress":
      return "requestInProgress";
    case "conflict":
      return "requestConflict";
    case "not_found":
      return "resourceNotFound";
    case "invalid_request":
      return "requestRejected";
    case "forbidden":
      return "operationUnavailable";
    case "unavailable":
      return "serviceUnavailable";
  }
  switch (error.status) {
    case 409:
      return "requestConflict";
    case 404:
      return "resourceNotFound";
    case 400:
    case 422:
      return "requestRejected";
    case 403:
      return "operationUnavailable";
    case 429:
      return "tooManyRequests";
    case 503:
      return "serviceUnavailable";
    default:
      return "requestFailed";
  }
}
