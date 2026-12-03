import type { RuntimeMessageKey } from "./i18n";

export class RuntimeRequestError extends Error {
  constructor(
    readonly status: number,
    readonly code: string | undefined,
  ) {
    super("Runtime request failed");
    this.name = "RuntimeRequestError";
  }
}

export function hasHttpStatus(error: unknown, ...statuses: number[]): boolean {
  return error instanceof RuntimeRequestError && statuses.includes(error.status);
}

export function runtimeErrorKey(error: unknown, fallback: RuntimeMessageKey): RuntimeMessageKey {
  if (!(error instanceof RuntimeRequestError)) return fallback;
  switch (error.code) {
    case "invalid_request":
      return "requestInvalid";
    case "unauthorized":
      return "requestUnauthorized";
    case "forbidden":
      return "requestForbidden";
    case "not_found":
      return "requestNotFound";
    case "conflict":
      return "requestConflict";
    case "unavailable":
      return "requestUnavailable";
    default:
      return fallback;
  }
}

/** An identity mutation link must come from the operator who requested the proof. */
export function identityErrorKey(error: unknown, fallback: RuntimeMessageKey): RuntimeMessageKey {
  return hasHttpStatus(error, 401, 404, 410)
    ? "identityRecovery"
    : runtimeErrorKey(error, fallback);
}
