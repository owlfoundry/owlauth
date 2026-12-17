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
  <a href="https://github.com/sponsors/wh1isper"><img src="https://img.shields.io/badge/Sponsor-wh1isper-ea4aaa?logo=githubsponsors&amp;logoColor=white" alt="Sponsor OwlAuth on GitHub" /></a>
</p>

<p align="center"><a href="https://owlauth-docs.owlfoundry.org/zh/">简体中文文档</a></p>

OwlAuth ships as a single Rust binary backed by PostgreSQL 17. One deployment manages multiple isolated Projects, each with its own shared user directory, Ed25519 signing keys, upstream OIDC/GitHub providers, passwordless email (OTP and magic links), signed webhooks, and embedded browser surfaces for sign-in and administration.

## Preview

<table>
  <tr>
    <td width="62%">
      <img src="docs/public/images/control-console.png" alt="OwlAuth Control Console Project workspace" />
      <p align="center"><sub><strong>Control Console</strong> (<code>/console/</code>) — Projects, Applications, providers, SMTP, keys, users, and webhooks</sub></p>
    </td>
    <td width="38%">
      <img src="docs/public/images/hosted-auth.png" alt="OwlAuth Hosted Auth UI showing Email, GitHub, and OIDC sign-in methods" />
      <p align="center"><sub><strong>Hosted Auth UI</strong> (<code>/auth/</code>) — PKCE handoff sign-in, email OTP/magic link, logout, and identity proof</sub></p>
    </td>
  </tr>
</table>

## Features

- **Project-scoped identity:** Share a user directory across related Applications. Each Project has its own signing keys, sessions, and providers.
- **Embedded web surfaces:** Serve the Hosted Auth UI (`/auth/`) on Auth and the Control Console (`/console/`) on Control directly from the server binary under a strict no-inline CSP.
- **Upstream providers & passwordless email:** Connect GitHub, OIDC providers, and SMTP-backed email verification (one-time codes and explicit magic-link confirmation).
- **Official Runtime SDKs:** Zero-dependency TypeScript (`@owlauth/client`), standard-library Python (`owlauth-client`), and async Rust (`owlauth-client`).
- **Backend Server API & webhooks:** Read current user records and Application projections, and check tokens live with a Project server key. Subscribe to signed `user.projection.*` webhook deliveries.
- **Operator CLI & remote MCP:** Administer deployments from the `owlauth` CLI with discovery pinning, or enable optional Streamable HTTP MCP on Control.

## Quickstart

Launch PostgreSQL 17 and OwlAuth with [`compose.yml`](compose.yml), unlock the Control Console at `/console/`, and complete a verified sign-in by following the **[Getting started guide](docs/guide/getting-started.md)** ([online docs](https://owlauth-docs.owlfoundry.org/guide/getting-started)).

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

OwlAuth is in **Beta**. Install the v1 schema in a fresh PostgreSQL database. See [CONTRIBUTING.md](CONTRIBUTING.md) for local development setup, commit conventions, and release rules, [spec/README.md](spec/README.md) for architectural invariants, and [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

Support OwlAuth through [GitHub Sponsors](https://github.com/sponsors/wh1isper) or learn more about [OwlFoundry](https://owlfoundry.org).

## License

[BSD 3-Clause](LICENSE)
