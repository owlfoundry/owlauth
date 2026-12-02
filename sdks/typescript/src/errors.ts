export class OwlAuthError extends Error {
  readonly retryable: boolean;

  constructor(
    readonly code: string,
    message: string,
    readonly status: number | null = null,
    readonly requestId: string | null = null,
  ) {
    super(message);
    this.name = "OwlAuthError";
    this.retryable = code === "timeout" || code === "network_error" ||
      status === 408 || status === 429 || (status !== null && status >= 500 && status <= 599);
  }
}
