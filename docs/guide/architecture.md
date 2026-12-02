# Architecture

OwlAuth serves three API surfaces on two listeners. PostgreSQL is the shared durable authority. A deployment can run both listeners in one process or run Auth and Control separately.

| Surface | Listener | Credential | Responsibility |
| --- | --- | --- | --- |
| Runtime | Auth | Publishable Application binding for login; operation-specific proof, cookie, or session credential thereafter | Sign-in, user identity proof, sessions, current user, Project JWKS |
| Server API | Auth | Project server key | Backend identity reads and live access-token introspection |
| Control | Control | Deployment operator key | Project, Application, provider, user, key, SMTP, and webhook administration |

```mermaid
flowchart LR
    App[Application or browser] --> Runtime[Runtime API]
    Backend[Application backend] --> Server[Server API]
    Operator[Operator or automation] --> Control[Control API]
    Runtime --> PG[(PostgreSQL)]
    Server --> PG
    Control --> PG
    Runtime --> Providers[Upstream identity providers]
```

Runtime and Server API share Auth availability at the listener level, but use separate routers, credentials, response policies, and pools. Auth readiness checks both pools; Control readiness checks its own. Put the Control listener on an operator network. Co-locating the listeners does not make their keys interchangeable.

## Project and Application

A Project is the isolation boundary for identities, signing keys, and sessions. Its Applications share the Project user directory but configure their own allowed origins, redirect URIs, provider assignments, email assignment, and user projections. Control uses resource IDs for administration; the Runtime SDK uses the Project and Application public IDs and an Application publishable key.

OwlAuth acts as an OAuth/OIDC client to upstream providers. Downstream Applications use the OwlAuth login and session protocol, not generic OAuth discovery. An Application owns its own authorization decisions.

## Integration boundaries

The [Runtime SDKs](sdks.md) implement the Application protocol. Backends use the separate Server API OpenAPI contract. Operators use Control through the embedded Control Console (`/console/`), direct HTTP, the CLI, or [remote MCP](agent-integrations.md). `make openapi` exports one contract for each surface into `target/openapi/`.

`owlauth-server` embeds two isolated browser applications compiled against their respective OpenAPI contracts: the Hosted Auth UI on Auth (`/auth/`) for login, email proof, browser logout, and identity mutation ceremonies, and the Control Console on Control (`/console/`) for operator administration. Neither browser surface imports the Server API contract or persists privileged credentials in browser storage.
