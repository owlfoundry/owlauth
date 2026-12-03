<p align="center">
  <img src="docs/public/favicon.svg" width="56" height="56" alt="OwlAuth" />
</p>

<h1 align="center">OwlAuth</h1>

<p align="center">
  Self-hosted, project-scoped authentication and identity infrastructure backed by PostgreSQL.
</p>

<p align="center">
  <a href="https://github.com/owlfoundry/owlauth/actions/workflows/ci.yml"><img src="https://github.com/owlfoundry/owlauth/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-BSD--3--Clause-0f766e.svg" alt="BSD 3-Clause License" /></a>
  <a href="https://owlauth-docs.owlfoundry.org"><img src="https://img.shields.io/badge/docs-owlauth--docs.owlfoundry.org-0f766e.svg" alt="Documentation" /></a>
</p>

OwlAuth ships as a single Rust binary backed by PostgreSQL 17. One deployment manages multiple isolated Projects, each with its own shared user directory, Ed25519 signing keys, upstream OIDC/GitHub providers, passwordless email (OTP and magic links), signed webhooks, and embedded browser surfaces for sign-in and administration.

## Preview

<table>
  <tr>
    <td width="62%">
      <img src="docs/public/images/control-console.png" alt="OwlAuth Control Console managing Project Applications and sign-in methods" />
      <p align="center"><sub><strong>Control Console</strong> (<code>/console/</code>) — Projects, Applications, providers, SMTP, keys, users, and webhooks</sub></p>
    </td>
    <td width="38%">
      <img src="docs/public/images/hosted-auth.png" alt="OwlAuth Hosted Auth UI showing Email, GitHub, and OIDC sign-in methods" />
      <p align="center"><sub><strong>Hosted Auth UI</strong> (<code>/auth/</code>) — PKCE handoff sign-in, email OTP/magic link, logout, and identity proof</sub></p>
    </td>
  </tr>
</table>

## Features

- **Project-scoped identity:** Share one user directory across related Applications while keeping signing keys, sessions, and providers isolated per Project.
- **Embedded web surfaces:** Serves the Hosted Auth UI (`/auth/`) on Auth and the Control Console (`/console/`) on Control directly from the server binary under a strict no-inline CSP.
- **Upstream providers & passwordless email:** Connect GitHub, OIDC providers, and SMTP-backed email verification (one-time codes and explicit magic-link confirmation).
- **Official Runtime SDKs:** Zero-dependency TypeScript (`@owlauth/client`), standard-library Python (`owlauth-client`), and async Rust (`owlauth-client`).
- **Backend Server API & webhooks:** Read current user records, Application projections, and live token introspection with Project server keys; subscribe to signed `user.projection.*` webhook deliveries.
- **Operator CLI & remote MCP:** Administer deployments from the `owlauth` CLI with discovery pinning, or enable optional Streamable HTTP MCP on Control.

## Quickstart

Start OwlAuth and PostgreSQL 17 with [`compose.yml`](compose.yml). Generate four distinct random keys once into `.env.quickstart` (keep this file persistent across restarts):

```sh
key() { openssl rand 32 | openssl base64 -A | tr '+/' '-_' | tr -d '='; }
cat > .env.quickstart <<EOF
POSTGRES_PASSWORD=$(key)
OWLAUTH_DEPLOYMENT_ID=local-quickstart
OWLAUTH_RUNTIME_ROOT_KEYS=1:$(key)
OWLAUTH_CUSTODY_ROOT_KEYS=1:$(key)
OWLAUTH_SERVER_KEY_DIGEST_KEYS=1:$(key)
OWLAUTH_CONTROL_API_KEY=owl_ctrl_v1_$(key)
EOF

docker compose --env-file .env.quickstart up -d
```

Verify both listeners are ready:

```sh
curl -fsS http://127.0.0.1:8080/ready
curl -fsS http://127.0.0.1:8081/ready
```

Open **`http://localhost:8081/console/`** and unlock the Control Console with `OWLAUTH_CONTROL_API_KEY` from `.env.quickstart` to create your first Project, Application, and sign-in method. Pin `OWLAUTH_IMAGE=ghcr.io/owlfoundry/owlauth:<version>` to a released tag for production deployments.

For building from source or running the local development environment, see [CONTRIBUTING.md](CONTRIBUTING.md).

## Architecture

OwlAuth separates public Runtime traffic, backend Server API reads, and deployment-wide Control administration across two listeners backed by PostgreSQL:

```mermaid
flowchart LR
    Browser[User browser / App] --> Auth["Auth listener (:8080)"]
    Backend[Application backend] --> Auth
    Operator[Operator / CLI / MCP] --> Control["Control listener (:8081)"]
    Auth --> Runtime["Runtime API + Hosted UI (/auth/)"]
    Auth --> Server["Server API (Project server key)"]
    Control --> Admin["Control API + Console (/console/)"]
    Runtime --> PG[(PostgreSQL 17)]
    Server --> PG
    Admin --> PG
    Runtime --> Providers[Upstream OIDC / GitHub / SMTP]
```

Applications handle product authorization (organizations, roles, billing, and resource access) using the Project user ID (`sub`) and verified claims issued by OwlAuth.

## SDKs & CLI

| Component | Package / Install | Documentation |
| --- | --- | --- |
| TypeScript SDK | `pnpm add @owlauth/client` | [TypeScript README](sdks/typescript/README.md) |
| Python SDK | `pip install owlauth-client` | [Python README](sdks/python/README.md) |
| Rust SDK | `cargo add owlauth-client` | [Rust README](sdks/rust/README.md) |
| Control CLI | `curl -fsSL https://raw.githubusercontent.com/owlfoundry/owlauth/main/scripts/install.sh \| sh` | [CLI README](crates/owlauth-cli/README.md) |

## Documentation

- [Getting started](docs/guide/getting-started.md) — From first boot to a verified sign-in
- [Hosted Auth UI & Control Console](docs/guide/web-surfaces.md) — Using `/auth/` and `/console/`
- [Deployment](docs/guide/deployment.md) — Production topology, key rotation, and pruning
- [Architecture](docs/guide/architecture.md) — Listeners, surfaces, and OpenAPI contracts
- [Runtime SDKs](docs/guide/sdks.md) — TypeScript, Python, and Rust integration guides
- [Building a SaaS](docs/guide/building-saas.md) — Server API reads, introspection, and webhook verification
- [CLI & agent integrations](docs/guide/agent-integrations.md) — Discovery-pinned CLI and remote MCP
- [Security](docs/guide/security.md) — Credential boundaries and token verification

## Status & Contributing

OwlAuth is currently in **Beta** (`v1` architecture on a fresh PostgreSQL baseline). See [CONTRIBUTING.md](CONTRIBUTING.md) for local development setup, `make` targets, commit conventions, and release rules, [spec/README.md](spec/README.md) for v1 architectural invariants, and [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## License

[BSD 3-Clause](LICENSE)
