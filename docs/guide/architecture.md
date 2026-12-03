# Architecture

OwlAuth serves three HTTP API surfaces and two embedded browser applications across two listeners backed by PostgreSQL 17. A deployment can run both listeners in one process (`OWLAUTH_MODE=all`) or split Auth and Control into separate processes sharing the same database.

| Surface | Listener | Credential | Responsibility |
| --- | --- | --- | --- |
| Runtime API & Hosted UI (`/auth/`) | Auth | Application publishable key for login start; transaction cookies, CSRF, or session tokens thereafter | Sign-in, email proof, browser logout, identity proof, sessions, current user, Project JWKS |
| Server API | Auth | Project server key | Backend identity reads, email lookup, and live access-token introspection |
| Control API & Console (`/console/`) | Control | Deployment operator key | Project, Application, provider, user, key, SMTP, and webhook administration |

```mermaid
flowchart LR
    Browser[User browser / App] --> Auth["Auth listener"]
    Backend[Application backend] --> Auth
    Operator[Operator / CLI / MCP] --> Control["Control listener"]
    Auth --> Runtime["Runtime API + Hosted UI (/auth/)"]
    Auth --> Server["Server API"]
    Control --> Admin["Control API + Console (/console/)"]
    Runtime --> PG[(PostgreSQL 17)]
    Server --> PG
    Admin --> PG
    Runtime --> Providers[Upstream OIDC / GitHub / SMTP]
```

Runtime and Server API share the Auth listener while maintaining separate routers, credentials, response policies, and PostgreSQL pools. Auth `/ready` checks both pools; Control `/ready` checks its own. Put Control on an operator-only network.

## Project and Application model

A **Project** is the isolation boundary for user directories, Ed25519 signing keys, providers, and sessions. Related **Applications** inside a Project share that user directory while each defining its own allowed origins, redirect URIs, assigned sign-in methods, user projection fields, and webhook endpoints.

- Control and Server API paths take internal resource UUIDs (`project_id`, `application_id`).
- Runtime APIs, SDKs, and JWT `aud`/`app_id` claims use public IDs (`owl_prj_...`, `owl_app_...`) and publishable keys (`owl_pk_...`).
- OwlAuth acts as an OAuth/OIDC client to upstream providers; downstream Applications integrate through OwlAuth's PKCE handoff protocol.
- Applications own product authorization (memberships, roles, billing, and resource access).

## OpenAPI contracts and embedded web assets

The server binary can export all three OpenAPI 3.1 contracts directly without a source checkout:

```sh
owlauth-server --openapi runtime > runtime.json
owlauth-server --openapi server > server.json
owlauth-server --openapi control > control.json
```

From a source checkout, `make openapi` exports all three contracts into `target/openapi/`.

The [Hosted Auth UI and Control Console](web-surfaces.md) are compiled independently against their respective Runtime and Control OpenAPI contracts, fingerprinted, verified by SHA-256 at build and startup, and embedded into `owlauth-server`. The [Runtime SDKs](sdks.md) implement the Application protocol; backends call the Server API directly using `server.json`; operators manage deployments via `/console/`, the [CLI, or remote MCP](agent-integrations.md).
