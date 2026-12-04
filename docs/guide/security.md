# Security

## Credential boundaries

- **Publishable keys (`owl_pk_...`):** Identify an Application when starting Runtime login flows. Protect PKCE verifiers, handoff codes, session tokens, and hosted proof URLs as secrets.
- **Project server keys (`owl_sk_v1_...`):** Authorize backend Server API reads and live token introspection within one Project. Store them in a backend secret manager, capture them once on creation, and revoke them on rotation or exposure.
- **Control operator key (`owl_ctrl_v1_...`):** Grants deployment-wide Control authority across HTTP, CLI, Control Console, and optional remote MCP. Keep it out of end-user application browsers, source repositories, logs, and untrusted prompts. In the official [Control Console](web-surfaces.md) on the Control origin, operators exchange it for a signed, 24-hour `HttpOnly` browser session. The Console does not retain the key; locking clears the cookie and key rotation invalidates prior sessions.

## Application sign-in hygiene

- Register exact Application allowed origins and redirect URIs.
- Bind each pending login transaction (`state` and PKCE verifier) to the initiating browser session, verify the full callback URL, and consume the pending record once when exchanging `handoff_code`.
- Strip callback query parameters before rendering pages that could leak them via referrer headers.
- Serialize token refresh calls and atomically replace both access and refresh tokens. On an ambiguous handoff or refresh failure, reauthenticate cleanly.

## Verify access tokens at the trust boundary

Verify JWTs with a vetted library against `/projects/{project_public_id}/.well-known/jwks.json` on Auth:

- Pin the algorithm to `EdDSA` and match `kid`.
- Verify signature, `exp`/`nbf`, `iss` (`{OWLAUTH_AUTH_URL}/projects/{project_public_id}`), and `aud` (`project_public_id`).
- Check `app_id` when restricting a route to a specific Application.

Offline JWKS verification checks token validity through `exp` without consulting live session or user status. For endpoints that need immediate session revocation and user-disablement checks, call `POST /v1/projects/{project_id}/tokens/introspect` with a Project server key.

## Operational hardening

- Terminate HTTPS in front of Auth and isolate Control behind an operator VPN or private ingress.
- Use dedicated PostgreSQL serving roles with `OWLAUTH_MIGRATION_MODE=verify` and restrict outbound provider/SMTP/webhook destinations via Project egress policies.
- Back up PostgreSQL together with the matching `OWLAUTH_DEPLOYMENT_ID` and root key rings, and periodically test restore.

Report suspected vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/owlfoundry/owlauth/security/advisories/new).
