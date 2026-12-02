---
name: owlauth-integration
description: Integrate OwlAuth v1 using the Runtime SDKs, Project-key Server API, Control CLI, or optional remote Control MCP. Use for Project and Application setup, authentication and sessions, backend identity reads, deployment administration, and agent integration.
---

# OwlAuth v1 integration

Identify the surface before choosing an endpoint or credential. OwlAuth is Beta. The v1 backend, Control CLI, and three Runtime SDKs are implemented; the Hosted Auth UI and Control Console are being rebuilt against the v1 contracts. Do not advertise a finished frontend or a production support commitment.

| Request | Surface | Authority |
| --- | --- | --- |
| Sign in, exchange handoff, refresh, see the current user, or log out | Runtime on Auth | Project and Application public IDs and publishable key; proof or session token for protected operations |
| Read a Project directory or Application projection, look up verified email, or introspect an access token | Server API on Auth | Project server key, backend only |
| Configure Projects, Applications, identity providers, users, keys, SMTP, or webhooks | Control | Deployment operator key via direct HTTP, discovery-pinned CLI, or optional remote Streamable HTTP MCP |

## Runtime integration

Use `@owlauth/client` for TypeScript, `owlauth-client` with `from owlauth import Client` for Python, or `owlauth-client` with `owlauth_client::Client` for Rust. Read [the examples](references/sdk-examples.md). Inspect the package README and `sdks/spec/README.md` in a source checkout. Use exact allowed origins and registered redirects with the public Project and Application IDs. Downstream Applications use OwlAuth handoff, not a generic OAuth/OIDC client flow.

The Application owns navigation, pending-state and session storage, refresh serialization, callback cleanup, backend token verification, and product authorization. Validate the full callback URL and state before exchanging the handoff with the matching PKCE verifier. Never blindly retry an ambiguous handoff or refresh.

## Backend and operator integration

- Run `make openapi` from the source checkout to export `target/openapi/{runtime,server,control}.json` and verify exact methods, fields, and errors. Use direct HTTP or a separately generated backend client for the Server API; there is no official Server API SDK. Server API paths take resource IDs, not Runtime public IDs.
- Authenticate backend calls with a Project server key. Capture it on creation and store it in a secret manager. Keep it out of browser code and prompts. Verify JWTs for authentication; use introspection when the backend needs the current revocation decision.
- For CLI, preview `owlauth profile add NAME --endpoint ORIGIN`, review discovery, and repeat with `--yes` to pin. Inject the operator key through the credential environment variable. Verify commands with `owlauth --help`. Use env-name or stdin secret flags and capture one-time results outside chat. Replaying a successful idempotent mutation cannot recover the original secret.
- For MCP, use the Control discovery `mcp_url` when `OWLAUTH_CONTROL_MCP_ENABLED=true`. Configure Streamable HTTP with the operator bearer. The plugin does not launch or package a local MCP process. Tools use deployment-wide Control authority; do not invoke secret-bearing operations when a direct operator workflow can keep values outside model context.

Confirm the intended deployment and obtain authority before administrative changes. Never request raw provider or SMTP secrets, signing keys, server keys, operator credentials, session tokens, or proof URLs in chat.
