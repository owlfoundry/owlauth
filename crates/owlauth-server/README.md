# OwlAuth v1 server foundation

This rewrite branch uses a single clean PostgreSQL baseline. The Wave 1 binary
serves liveness and readiness for Auth and Control, plus Control discovery and
operator-authenticated system capabilities. The three OpenAPI documents define
business operations for the next wave; their handlers are not installed yet.

## Start the foundation

Run `cargo run -p owlauth-server` with these settings. Use an empty PostgreSQL
17 database for the first `auto` startup; use `verify` and restricted serving
roles for subsequent deployments. The v0 schema is not an upgrade source.

| Environment variable (prefix `OWLAUTH_`) | Default or purpose |
| --- | --- |
| `MODE` | `all`, `auth`, or `control`; `all` starts both listeners |
| `AUTH_LISTEN`, `CONTROL_LISTEN` | `127.0.0.1:8080`, `127.0.0.1:8081` |
| `AUTH_URL`, `CONTROL_URL` | `http://localhost:8080`, `http://localhost:8081`; public HTTPS origins in non-local deployments |
| `DEPLOYMENT_ID` | Required stable, non-secret custody and discovery identifier |
| `DATABASE_URL` | Optional common PostgreSQL URL fallback for active roles |
| `RUNTIME_DATABASE_URL`, `SERVER_DATABASE_URL`, `CONTROL_DATABASE_URL` | Override the fallback for the corresponding plane; only enabled planes require a URL |
| `MIGRATION_MODE`, `MIGRATION_DATABASE_URL` | `verify` by default; `auto` uses the migration override or fallback |
| `RUNTIME_POOL_SIZE`, `SERVER_POOL_SIZE`, `CONTROL_POOL_SIZE` | `20`, `10`, `10` |
| `DB_ACQUIRE_TIMEOUT_MS`, `DB_LOCK_TIMEOUT_MS`, `DB_STATEMENT_TIMEOUT_MS`, `DB_IDLE_TRANSACTION_TIMEOUT_MS` | `3000`, `1000`, `5000`, `10000` |
| `MIGRATION_STATEMENT_TIMEOUT_MS` | `60000` |
| `RUNTIME_ROOT_KEYS`, `CUSTODY_ROOT_KEYS`, `SERVER_KEY_DIGEST_KEYS` | Required independent key rings, each `version:base64url` with 32-byte unpadded keys, comma-separated with the active write version first |
| `CONTROL_API_KEY` | Required in Control mode; `owl_ctrl_v1_` followed by a distinct 32-byte unpadded base64url secret |
| `REQUEST_TIMEOUT_MS`, `EGRESS_TIMEOUT_MS` | `15000`, `5000` |
| `EGRESS_CA_FILE` | Optional PEM CA bundle added to public TLS roots for outbound connections |
| `ALLOW_HTTP_LOOPBACK_PROVIDERS` | `false`; allows plain HTTP only for the `localhost` DNS name resolving exclusively to loopback |
| `CONTROL_MCP_ENABLED` | `false`; reserved for Wave 2 wiring; Wave 1 does not advertise an MCP endpoint |

All enabled PostgreSQL URLs must name the same TCP host, port, and database.
Use per-plane roles and a separate schema-owner migration role for deployment;
the fallback is convenient for disposable development databases. Serving roles
need read access to `public._sqlx_migrations` for startup verification.

Generate each root or operator secret independently using a cryptographic
random generator. Distribute new and retained root versions to all relevant
processes before switching writes to that version. For example, deploy `1:old,2:new`
first and then `2:new,1:old`. Retain old versions while
any persisted envelope or digest still references them. The versioned crypto
primitives support overlapping reads; automated retirement is outside this
milestone.

The optional `hosted-web` Cargo feature validates prepared `web/dist` assets
at build time. It is off by default. Existing v0 web clients, CLI, SDK, and
repository-wide release tooling need their own migration to the v1 contracts.

## Wave 2 ownership and durable invariants

- Runtime owns `db/{auth,sessions,identities}.rs`, `providers/{oidc,github}.rs`,
  `service/{auth,sessions,identity_mutation}.rs` and `http/runtime.rs`. Use a
  single transaction with project-scoped queries; lock both merge users in
  ascending UUID order and enforce the cap of 64 distinct app bindings before
  committing. Handoff/refresh digests select the persisted key version.
- Control/Server API own `db/{control,server_api,audit}.rs`,
  `service/{control,server_api}.rs` and `http/{control,server,mcp}.rs`. Control
  handles stage deletion; record only credential-free idempotency results.
  `signing_key_operations` is for external `StableOperation` reconciliation,
  not locally generated signing keys or configuration secret replacement.
- Delivery owns `db/outbox.rs`, `providers/{smtp,webhook_http}.rs`,
  `service/{mail,webhooks}.rs`, `workers/mod.rs` and `maintenance.rs`. SMTP
  selection admits the same project's configuration or the deployment default
  only, and an in-flight challenge must match the selected SMTP security
  revision. A magic transfer is part of its challenge. Webhook endpoints hold
  one current secret and at most one expiring previous secret; do not rotate
  again during an active overlap.
- `crypto::providers` owns SPI registrations. Persist provider ID, provider
  format, stable owner identity and generation alongside custody handles;
  envelope root version and provider format version are independent.
- `providers::egress` validates and pins destination addresses. HTTP adapters
  must send via the returned request builder; SMTP must use the checked socket
  addresses and retain the hostname for TLS verification.

## Validate

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
OWLAUTH_REQUIRE_DOCKER=1 cargo test -p owlauth-server
```
