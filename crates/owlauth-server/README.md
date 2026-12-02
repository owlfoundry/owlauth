# OwlAuth v1 server

`owlauth-server` serves Project Runtime (including the embedded Hosted Auth UI at `/auth/`) and Server API on Auth, and operator HTTP, the embedded Control Console (`/console/`), and optional MCP on Control. Auth and Control can run together or in separate processes.

## Configuration

Use an empty PostgreSQL 17 database for the first `auto` startup, then `verify` with restricted serving roles. The v0 schema is not an upgrade source. Load the environment before running `cargo run --locked --package owlauth-server`. Use the root [example](../../.env.example) only for disposable local work.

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
| `ALLOW_HTTP_LOOPBACK_PROVIDERS` | `false`; permits loopback HTTP in the upstream transport for development; Control still requires HTTPS issuer URLs |
| `CONTROL_MCP_ENABLED` | `false`; when enabled, Control discovery advertises remote Streamable HTTP MCP |

All enabled PostgreSQL URLs must name the same host, port, and database. Set each serving role separately and use a schema-owner migration role in `auto` mode. Startup verification requires read access to `public._sqlx_migrations`. The database lock timeout must be lower than serving and migration statement timeouts. Both listeners expose `/health` and `/ready`; Auth readiness checks Runtime and Server API pools.

Generate independent roots and operator credentials using a cryptographic random generator. Distribute all retained read versions before switching the active write version. Retain old versions while persisted envelopes or digests still reference them. See [operations](../../spec/06-operations-configuration-and-security.md) for recovery and key custody boundaries.

## Maintenance and contracts

```sh
owlauth-server maintenance prune --batch-size 1000
```

The retention command uses the first set URL from `OWLAUTH_CONTROL_DATABASE_URL`, `OWLAUTH_RUNTIME_DATABASE_URL`, and `OWLAUTH_DATABASE_URL`. It verifies the schema and emits a JSON count report. Batch sizes are 1–10,000, with a default of 1,000 per class. Schedule this separately from serving and grant the job access to the retention tables.

Run `make openapi` at the repository root for the three independent contracts. The binary also supports `owlauth-server --openapi runtime`, `--openapi server`, and `--openapi control`.

## Implementation map

- Runtime: `http/runtime.rs`, `service/{auth,sessions,identity_mutation}.rs`, `db/{auth,sessions,identities}.rs`, and provider adapters.
- Control and Server API: `http/{control,server,mcp}.rs`, `service/{control,server_api}.rs`, and `db/{control,server_api,audit}.rs`.
- Delivery and retention: `db/outbox.rs`, `service/{mail,webhooks}.rs`, `workers/mod.rs`, and `maintenance.rs`.
- Custody: `crypto::providers` registers the SPI; `signing_key_operations` is for stable external signing operations. Preserve context, provider ID and format, and separate local envelope key versions.

See [storage and migration rules](../../spec/04-storage-and-migrations.md). Run `make check`, `make test`, and `make test-pg` from the repository root for changes to durable behavior.
