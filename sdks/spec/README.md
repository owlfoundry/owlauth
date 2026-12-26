# OwlAuth Runtime SDK v1

The official TypeScript, Python, and Rust clients implement Runtime Project Auth. The Runtime DTOs in [`runtime.rs`](../../crates/owlauth-types/src/runtime.rs) and the server router in [`runtime.rs`](../../crates/owlauth-server/src/http/runtime.rs) define the wire protocol. [`conformance.json`](conformance.json) is the shared executable example corpus, not a second schema. JSON field names on the wire are snake case.

## HTTP surface

Paths beginning with `$auth` are relative to the configured Runtime base and expand to `/v1/projects/{project_public_id}/auth`. IDs identify one configured Project and Application. The Application publishable key is sent only when starting login.

| Method and path                                           | Input                                                                          | Success                           |
| --------------------------------------------------------- | ------------------------------------------------------------------------------ | --------------------------------- |
| `GET $auth/config`                                        | Query `application_id`                                                         | `200` public Application config   |
| `GET /projects/{project_public_id}/.well-known/jwks.json` | —                                                                              | `200` JWKS                        |
| `POST $auth/login/start`                                  | `application_id`, `publishable_key`, `redirect_uri`, `pkce_challenge`, `state` | `201` hosted URL and expiry       |
| `POST $auth/handoff/exchange`                             | `application_id`, `handoff_code`, `pkce_verifier`                              | `200` session tokens              |
| `POST $auth/sessions/refresh`                             | `application_id`, `refresh_token`                                              | `200` replacement session tokens  |
| `POST $auth/sessions/renew`                               | `application_id`, `refresh_token`                                              | `200` replacement session tokens  |
| `GET $auth/users/me`                                      | Bearer access token                                                            | `200` current user and projection |
| `POST $auth/sessions/logout`                              | Bearer access token                                                            | `204` with no body                |
| `POST $auth/browser-logout/prepare`                       | Bearer access token, JSON `redirect_uri`                                       | `201` hosted URL and expiry       |

Application config and current user replies must match the configured Project and Application. Bearer-only logout operations act on the supplied token, which the application must source from its own session. Timestamps are server strings. Token replies contain `access_token`, `refresh_token`, `token_type`, `expires_in`, and `session_expires_at`. Replace both tokens on successful refresh. Browser logout preparation returns a URL for the caller to navigate to; it does not itself clear a browser session.

## Explicit session renewal

Handoff exchange, refresh, and renewal can include `idle_renewal_available: true` in the token reply. The SDK exposes that field on a separate `SessionGrant` with nested `tokens`; absent or null maps to false for servers without this capability. Existing token-only exchange, callback completion, and refresh methods retain their previous signatures and return types. The grant variants are `exchangeHandoffGrant`, `completeLoginGrant`, and `refreshGrant` in TypeScript and their snake-case equivalents in Python and Rust. `renew` returns a `SessionGrant` in all three SDKs.

Call `renew` with the current refresh token only when the grant advertises support and the Application observes user activity. Ordinary refresh does not slide the idle deadline. Serialize both operations against the same stored grant and replace the pair together on success. Use the capability from the latest reply. An unavailable renewal leaves a live, unconsumed grant usable for its remaining lifetime; the ordinary refresh path remains available. Application logout works after natural expiry of the Project browser session; hosted logout still requires the live browser session to confirm revocation.

Coalesce frequent activity across tabs and replicas; background requests do not count as activity. Keep any coalescing interval short enough for the remaining grant lifetime. An HTTP 429 describes the response, not whether a request reached Runtime. Preserve the current proof for a later activity attempt only if trusted deployment infrastructure can establish that the request was not forwarded. An ambiguous outcome may already have consumed the proof; never retry it blindly. The SDK does not negotiate infrastructure-specific admission signals or schedule retries.

## Hosted login and callbacks

Generate independent state and PKCE verifier values from 32 CSPRNG bytes each, encoded as unpadded base64url. `pkce_challenge` is the unpadded base64url SHA-256 of the verifier's ASCII bytes. The caller retains the pending login, including the verifier, redirect URI, and state, and navigates the browser to `hosted_url`.

The server appends `handoff_code` and `state` to the registered redirect URI (retaining its existing query). `code` is an upstream provider parameter, never an Application handoff. For a full callback URL, require the pending redirect URI's origin and path, after URL normalization, with no credentials or fragment. Use ASCII A-label hostnames for portability (Punycode for internationalized domains). A query-only input explicitly leaves URL binding to the caller. Require one nonempty state and compare it in constant time for equal-length values; reject duplicate state or handoff parameters. A state-validated query with a single nonempty `error` but no handoff is reported as `callback_error`; its `error_description` is not surfaced. After validating the interaction and registered redirect, Runtime can return `access_denied`, `provider_unavailable`, or `provider_error` with the original state. Invalid or expired authority returns a Runtime HTTP error without redirecting. Other callback parameters are not used.

Use the validated handoff code with the verifier from that same transaction. Consume caller-held pending state once, remove sensitive callback parameters from application URLs, and serialize concurrent refresh attempts in the caller. The SDK owns no navigation, persistence, cookie jar, background refresh, or access-token verification.

Login accepts optional `ui_locale` and `provider_key`; browser logout preparation accepts optional `ui_locale`. Use the key from the Application config. Runtime validates and pins the provider before creating the login; navigation still starts at the returned OwlAuth `hosted_url`. Unset options are omitted from the wire for compatibility with older servers. Use options only when the server supports them. TypeScript accepts an options object, Python uses keyword-only arguments, and Rust exposes `start_login_with_options` and `prepare_browser_logout_with_options` alongside the original methods.

## Transport and errors

Require HTTPS unless explicitly allowing HTTP for `localhost`, `127.0.0.1`, or `::1`. Use HTTP(S) URLs without credentials or fragments. Do not follow API redirects, send cookies, retry requests automatically, or retain credentials between operations. Enforce a configurable finite request timeout (default 10 seconds) and a 1 MiB cap on response bodies. Injected transports are trusted application code. They must enforce the configured request deadline (the `timeout` argument in seconds in Python), avoid API redirects and cookies, and bound response reads.

A Runtime error preserves `code`, HTTP status, `message`, and `request_id` from the bounded JSON envelope, stripping control characters, bounding diagnostic fields, and masking echoed request credentials. Malformed error bodies map to `http_error`. Local failures include `invalid_configuration`, `invalid_callback`, `state_mismatch`, `callback_error`, `timeout`, `network_error`, `redirect_rejected`, `response_too_large`, or `invalid_response`, with no status for failures before an HTTP response. A timeout, network failure, or HTTP 408, 429, or 5xx sets `retryable`; this describes the failure, not permission to repeat a potentially consumed handoff or rotated refresh. Never include raw transport error text or raw bodies in diagnostics. Redact session tokens, handoff codes, verifiers, and hosted proof URLs in ordinary diagnostics; explicit serialization of sensitive records remains available to their owners.
