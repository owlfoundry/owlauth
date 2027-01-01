# 05. HTTP contracts and surface boundaries

[`owlauth-types`](../crates/owlauth-types/) owns method/path pairs, bodies, security schemes, public fields, and pagination shapes. Run `make openapi` for `target/openapi/runtime.json`, `server.json`, and `control.json`. The exports are independent; do not combine them into a client-facing schema.

| Boundary | Main routes | Authentication and policy |
| --- | --- | --- |
| Runtime on Auth | `/v1/projects/{project_public_id}/auth/...`, `/auth/...`, Project JWKS and upstream callback under `/projects/...` | Public Application binding, browser proof, PKCE, or Application tokens according to the operation. Runtime-only CORS: Auth origin for browser-proof actions, configured Application origins for eligible public SDK actions. |
| Server API on Auth | `/v1/projects/{project_id}/users...`, Application projection, introspection | Project bearer key, no browser CORS, private no-store response. Backend-only. |
| Control on Control | `/.well-known/owlauth`, `/v1/system`, `/v1/projects...`, deployment SMTP, optional `/mcp` | Public discovery without secrets, authorized business routes using the deployment operator bearer. |

Application-origin CORS admission checks the Project's active Application origin set. The service must still enforce the selected Application binding where the operation requires it. CORS is not a credential and does not protect calls that arrive without an `Origin` header. JWKS, hosted bootstrap and callback routes have their own response policies.

Both listeners expose `/health` and `/ready`. Auth readiness checks both Auth pools; Control readiness checks the Control pool. Discovery advertises Control identity and capabilities with an MCP URL only when configured. Control discovery is not user OIDC discovery.

## Runtime route groups

- Public Application config and JWKS expose only public values.
- Login start issues a hosted URL. Optional `provider_key` pins the interaction to an eligible provider; optional `ui_locale` sets a hosted language hint. JSON bootstrap still returns `200` with interaction data. HTML bootstrap returns `200` with the method picker for unpinned login or `303 See Other` for pinned login. Speculative prefetch is rejected without advancing the interaction. The bootstrap remains `no-store` and varies on `Accept`.
- Upstream callbacks, OTP verification, and magic-link confirmation prove identity. A magic-link open is not the same as proof confirmation. An upstream callback or login bootstrap can use `303` to return a [safe login error](03-project-auth-flows-and-security-invariants.md#login) and `state` to the registered Application. Existing callback query parameters are retained, with `error` reserved for the canonical failure code on error returns. A bound browser revisiting a [completed login](03-project-auth-flows-and-security-invariants.md#terminal-recognition) receives `200` HTML without `Location`.
- Handoff exchange, refresh, explicit renewal, current user, and Application logout implement the SDK boundary. Browser logout has separate prepare, bootstrap, and confirm operations; preparation accepts an optional `ui_locale`. Email challenge creation accepts optional `lang` for delivery copy.
- Identity mutation intents originate on Control; Runtime browser routes service the slots and confirmation described in [chapter 11](11-identity-connections-passwordless-email-and-user-sync.md).

Hosted bootstraps carry [Project presentation and locale](09-hosted-web-surfaces-and-control-auth.md#hosted-presentation-and-locale). Control reads or updates the Project presentation at `GET /v1/projects/{project_id}/presentation` and `PUT /v1/projects/{project_id}/presentation`. The PUT compares the supplied `expected_revision` to `presentation_revision`, returns the updated settings and revision, and records the change in the audit log. A stale revision is a conflict. The CLI and MCP expose these Control operations.

`POST /v1/projects/{project_public_id}/auth/sessions/renew` accepts the refresh request shape. It returns the same token fields as refresh. Handoff and both rotations can include `idle_renewal_available: true` when the returned grant can extend; omission means unavailable. A live refreshable grant with no room to extend returns conflict on explicit renewal without rotating its proof. See the [SDK contract](../sdks/spec/README.md) for compatibility and caller behavior.

Control provides `GET` and `PUT /v1/projects/{project_id}/applications/{application_id}/session-policy` using UUIDs. The PUT compares `expected_revision` to the independent policy revision, audits the mutation, and returns the saved policy and Project lifetime. A stale revision returns conflict. The CLI and Console expose the policy subresource.

## Control user directory

Control user responses expose the selected verified email in plaintext to deployment operators. Among identities with verified email, the primary profile wins, then email sign-in identities, then the earliest creation time and lowest identity ID. Identity rows expose their own verified email. Rows without a verified email and merged user tombstones return `null`.

User enable and disable replays retain the original mutation metadata and resolve the current verified email separately from the stored response. If opening the email envelope fails, enable, disable, and their replays return the status and revision with `email: null`. Server API email visibility follows the [Application projection contract](13-server-api-and-project-server-keys.md).

## Error and mutation contracts

Runtime and Server API have `{code, message, request_id}` errors; Control uses problem details. Do not forward raw database, upstream, or transport diagnostics. Response types enforce exposure: reveal fields belong only to explicit one-time success responses. A private/error response must not gain public cacheability because it shares a listener with a public Runtime document.

Use exact method, resource IDs, `expected_revision` where required, and cursor pagination from the contract. An accepted idempotency key scopes a supported mutation and safe replay metadata; it is not a general retry authorization, secret ledger, or revision override.
