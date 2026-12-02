# OwlAuth repository guide

Read [CONTRIBUTING.md](CONTRIBUTING.md) for validation, contribution, and release rules. Write English documentation in direct language and use Mermaid for diagrams.

## Architecture and source of truth

- [Server spec](spec/README.md) records v1 invariants; [SDK spec](sdks/spec/README.md) defines Runtime client behavior. [Public docs](docs/index.md) describe implemented capabilities, including the embedded Hosted Auth UI (`/auth/`) and Control Console (`/console/`).
- [`owlauth-types`](crates/owlauth-types/) owns the HTTP DTOs and three OpenAPI contracts. Edit the source types and regenerate contracts rather than hand-editing derived output. [`owlauth-key-provider`](crates/owlauth-key-provider/) owns the custody SPI.
- [`owlauth-server`](crates/owlauth-server/) composes the two listeners. Auth runs Runtime and Server API with distinct routers, credentials, policies, roles, and pool bounds; its readiness checks both pools. Control has its own listener, operator credential, and pool. PostgreSQL is the shared durable authority.
- [`owlauth-cli`](crates/owlauth-cli/) and remote MCP adapt the reviewed Control operations. The CLI and SDKs do not depend on the server implementation. Official TypeScript, Python, and Rust SDKs implement Runtime only. Server API is backend-only and OpenAPI-only. Browser code does not import Server API bindings or store privileged credentials.
- [`0001_initial.sql`](crates/owlauth-server/migrations/0001_initial.sql) is the single clean v1 baseline. Install it in an empty database; there is no v0 upgrade path. Once deployed, never edit, reorder, squash, or replace applied migrations. Append migrations and test both empty installation and upgrade from the deployed v1 history.
- Scope every durable join and mutation to its Project. Preserve revision/lock ordering, version-bound custody, and commit fences. Avoid database business triggers, fallback stores, or unreviewed secret delivery.

## Development targets

| Target | Purpose |
| --- | --- |
| `make install` | Fetch locked dependencies. |
| `make format` | Format Rust and Python (`cargo fmt --all`, `uv run ruff format sdks/python`). |
| `make check` | Check Rust formatting and Clippy (`-D warnings`), export OpenAPI, verify hosted-web contracts, boundaries, lint, format, types, and tests, type-check the TypeScript SDK, check Python with Ruff (lint and format), and verify release dev sentinels and Markdown links. |
| `make test` | Run Rust workspace, TypeScript and Python SDK, and script/release-tooling tests. |
| `make test-pg` | Run `OWLAUTH_REQUIRE_DOCKER=1 cargo test --workspace --all-features --locked`. |
| `make test-scripts` | Test installers, dev environment, and release tooling. |
| `make package-check` | Smoke-test Rust crate and SDK distributions. |
| `make build` | Build release `owlauth-server` and `owlauth` (package `owlauth-cli`). |
| `make openapi` | Export `target/openapi/{runtime,server,control}.json`. |
| `make web-contracts` | Regenerate hosted-web OpenAPI TypeScript contracts. |
| `make web-check` | Run hosted-web boundary, lint, format, type, and unit checks. |
| `make web-build` | Rebuild deterministic Runtime and Control hosted-web assets. |
| `make docker-build` | Build and smoke-test the server container image. |
| `make docs` / `make docs-build` | Serve or build the VitePress docs. |
| `make dev` / `make dev-check` | Start the backend and local database, or preflight tools and `.env` without starting services. |
| `make dev-up` / `make dev-down` | Start or stop local PostgreSQL. |
| `make dev-reset` | Recreate PostgreSQL and delete local data. |
| `make dev-logs` / `make dev-status` / `make dev-postgres` | Follow database logs, check the service, or open `psql`. |

Use `make install`, copy `.env.example` to `.env` on a fresh checkout, then `make dev`. Use `make test-pg` for persistence and concurrency changes. `make dev-reset` deletes local PostgreSQL data.

## Releases

Keep Cargo/npm manifests at `0.0.0-dev` and Python at `0.0.0.dev0`. Release tags are `server-v{version}`, `cli-v{version}`, `typescript-v{version}`, `python-v{version}`, and `rust-v{version}` on reviewed commits. Server and CLI share the `owlauth-types` version sequence; matching versions require the same commit and Server publishes first. Python tags use stable `X.Y.Z`. Release tooling derives versioned manifests in isolation; do not commit that output or move a published tag.
