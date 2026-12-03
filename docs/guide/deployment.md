# Deployment

OwlAuth runs as a single Rust binary backed by PostgreSQL 17. Prebuilt container images (`ghcr.io/owlfoundry/owlauth`) target `linux/amd64`; build locally from `Dockerfile` for ARM64 or custom targets. Always pin an explicit release tag (such as `ghcr.io/owlfoundry/owlauth:0.5.0`) in production.

## Quickstart vs production Compose

The repository root [`compose.yml`](https://github.com/owlfoundry/owlauth/blob/main/compose.yml) runs PostgreSQL 17 and `owlauth-server` in `all` mode on loopback ports (`127.0.0.1:8080` and `127.0.0.1:8081`) with `OWLAUTH_MIGRATION_MODE=auto` for rapid evaluation.

The published container image defaults to `OWLAUTH_MODE=auth` listening on `0.0.0.0:8080` with a built-in `/health` probe on port `8080`. When running `control` mode or a custom port, set `OWLAUTH_CONTROL_LISTEN=0.0.0.0:8081` (or your chosen bind address) and configure your container/orchestrator health check to probe `/health` and `/ready` on the active listener port.

## Listeners, URLs, and storage

| Setting | Purpose |
| --- | --- |
| `OWLAUTH_MODE` | `all` (binary default), `auth` (image default), or `control` |
| `OWLAUTH_AUTH_LISTEN`, `OWLAUTH_CONTROL_LISTEN` | Local socket bind addresses (`127.0.0.1:8080` and `127.0.0.1:8081` by default; use `0.0.0.0:...` inside containers) |
| `OWLAUTH_AUTH_URL`, `OWLAUTH_CONTROL_URL` | Canonical external origin URLs (`https://...` outside loopback, root path `/` only) |
| `OWLAUTH_DEPLOYMENT_ID` | Stable deployment identity bound to key custody and Control discovery |
| `OWLAUTH_DATABASE_URL` | Shared PostgreSQL URL fallback |
| `OWLAUTH_RUNTIME_DATABASE_URL`, `OWLAUTH_SERVER_DATABASE_URL`, `OWLAUTH_CONTROL_DATABASE_URL` | Dedicated least-privilege serving-role connections |
| `OWLAUTH_RUNTIME_POOL_SIZE`, `OWLAUTH_SERVER_POOL_SIZE`, `OWLAUTH_CONTROL_POOL_SIZE` | Per-pool connection limits (defaults `20`, `10`, `10`) |
| `OWLAUTH_MIGRATION_MODE`, `OWLAUTH_MIGRATION_DATABASE_URL` | `auto` applies baseline migrations with a schema owner; `verify` (default) validates applied history on startup |

All configured pools must target the same PostgreSQL host, port, and database. For production:

- Provision a fresh PostgreSQL 17 database for the v1 schema baseline.
- Use separate database roles per serving pool (`runtime`, `server`, `control`) with `verify` mode, and a separate schema owner role for `auto` migrations. Serving roles require `SELECT` on `public._sqlx_migrations`.
- Enforce PostgreSQL TLS (`sslmode=verify-full` with CA certificate) and size connection pools across replicas.
- Terminate HTTPS at a reverse proxy in front of Auth (`OWLAUTH_AUTH_URL`) and restrict Control (`OWLAUTH_CONTROL_URL`) to an operator network or VPN. Preserve the configured `Host` header when proxying Control (required for remote MCP admission).
- Both listeners expose `/health` and `/ready`; Auth readiness verifies both the Runtime and Server API pools, and Control verifies its own pool.

## Keys and protected configuration

| Setting | Purpose |
| --- | --- |
| `OWLAUTH_RUNTIME_ROOT_KEYS` | Runtime envelope encryption and digest protection |
| `OWLAUTH_CUSTODY_ROOT_KEYS` | Local software key-custody envelope protection |
| `OWLAUTH_SERVER_KEY_DIGEST_KEYS` | Project server-key credential digests |
| `OWLAUTH_CONTROL_API_KEY` | Required when Control runs: `owl_ctrl_v1_` + 32-byte unpadded base64url secret |
| `OWLAUTH_CONTROL_MCP_ENABLED` | `false` by default; enables Streamable HTTP MCP on Control |
| `OWLAUTH_EGRESS_CA_FILE` | Optional PEM CA bundle for outbound HTTPS/SMTP verification |
| `OWLAUTH_ALLOW_HTTP_LOOPBACK_PROVIDERS` | `false` by default; permits loopback HTTP in the upstream transport for local provider testing |

Generate four independent 32-byte keys (never reuse key material across trust domains):

```sh
key() { openssl rand 32 | openssl base64 -A | tr '+/' '-_' | tr -d '='; }
echo "OWLAUTH_RUNTIME_ROOT_KEYS=1:$(key)"
echo "OWLAUTH_CUSTODY_ROOT_KEYS=1:$(key)"
echo "OWLAUTH_SERVER_KEY_DIGEST_KEYS=1:$(key)"
echo "OWLAUTH_CONTROL_API_KEY=owl_ctrl_v1_$(key)"
```

Each key ring accepts comma-separated `version:base64url` entries with the active writer first. To rotate a ring, deploy the new key as a reader first, promote it to first position on the next rollout, and retain older versions while stored records still reference them. Store all secrets in a secret manager and back up both PostgreSQL and matching key rings together.

## Scheduled maintenance pruning

Run bounded pruning on a schedule using a database role with `DELETE` privileges on expired rows:

```sh
owlauth-server maintenance prune --batch-size 1000
```

The command reads the first set URL from `OWLAUTH_CONTROL_DATABASE_URL`, `OWLAUTH_RUNTIME_DATABASE_URL`, and `OWLAUTH_DATABASE_URL`, verifies schema history, clears expired proof, session, delivery, and idempotency records (accepted batch sizes `1`–`10000`), and prints a JSON report. See [Security](security.md) for credential and network boundaries.
