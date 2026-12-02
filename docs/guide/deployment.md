# Deployment

Run OwlAuth against PostgreSQL 17. Begin with a fresh database and the v1 baseline; an existing v0 database is not an upgrade source. Use a reviewed artifact for the v1 code you intend to deploy. From the corresponding source checkout, `make build` produces the release `owlauth-server` and `owlauth` binaries.

## Configure listeners and storage

| Setting | Purpose |
| --- | --- |
| `OWLAUTH_MODE` | `all` (default), `auth`, or `control` |
| `OWLAUTH_AUTH_LISTEN`, `OWLAUTH_CONTROL_LISTEN` | Local bind addresses (defaults `127.0.0.1:8080` and `127.0.0.1:8081`) |
| `OWLAUTH_AUTH_URL`, `OWLAUTH_CONTROL_URL` | Client-facing URLs; use HTTPS outside loopback |
| `OWLAUTH_DEPLOYMENT_ID` | Stable non-secret identity for custody and Control discovery |
| `OWLAUTH_DATABASE_URL` | Common PostgreSQL URL fallback |
| `OWLAUTH_RUNTIME_DATABASE_URL`, `OWLAUTH_SERVER_DATABASE_URL`, `OWLAUTH_CONTROL_DATABASE_URL` | Individual serving-role connections |
| `OWLAUTH_RUNTIME_POOL_SIZE`, `OWLAUTH_SERVER_POOL_SIZE`, `OWLAUTH_CONTROL_POOL_SIZE` | Maximum connections per serving pool (`20`, `10`, `10`) |
| `OWLAUTH_MIGRATION_MODE`, `OWLAUTH_MIGRATION_DATABASE_URL` | `auto` to apply the baseline with a schema owner; `verify` (default) to validate it on startup |

All configured pools must use the same PostgreSQL host, port, and database. Use a separate role per serving pool and a separate schema owner for migration. Serving roles need to read `public._sqlx_migrations`. When splitting processes, point both at the same durable database and use the same deployment ID and compatible key rings. Plan total PostgreSQL connections across all process replicas.

Reverse-proxy Auth for Application access and restrict Control ingress to operators. Configure separate TLS endpoints. Both listeners expose `/health` and `/ready`; Auth readiness checks Runtime and Server API pools, and Control checks its own. Publish only the origins clients are meant to use, and register the provider callback URIs returned by Control.

## Supply protected configuration

| Setting | Purpose |
| --- | --- |
| `OWLAUTH_RUNTIME_ROOT_KEYS` | Runtime envelope and digest protection |
| `OWLAUTH_CUSTODY_ROOT_KEYS` | Local software custody protection |
| `OWLAUTH_SERVER_KEY_DIGEST_KEYS` | Project server-key credential digests |
| `OWLAUTH_CONTROL_API_KEY` | Required when Control runs; `owl_ctrl_v1_` plus a 32-byte unpadded base64url secret |
| `OWLAUTH_CONTROL_MCP_ENABLED` | `false` by default; enables remote MCP on Control |
| `OWLAUTH_EGRESS_CA_FILE` | Optional PEM CA bundle for outbound TLS |
| `OWLAUTH_ALLOW_HTTP_LOOPBACK_PROVIDERS` | `false` by default; permits loopback HTTP in the upstream transport for development; Control still requires HTTPS for registered provider issuers |

Generate independent 32-byte random keys. Each ring is comma-separated `version:base64url` with unpadded values and the active writer first. Distribute a new version for reads before switching writes; retain old versions while stored data still references them. Keep operational secrets in a secret manager. The repository's `.env.example` contains public local test values.

## Retention and recovery

Schedule bounded pruning with a database role that can delete eligible rows. The command takes the first configured URL from `OWLAUTH_CONTROL_DATABASE_URL`, `OWLAUTH_RUNTIME_DATABASE_URL`, and `OWLAUTH_DATABASE_URL`, in that order. It verifies the existing schema and emits a JSON report.

```sh
owlauth-server maintenance prune --batch-size 1000
```

The default batch size is 1,000 per class; accepted sizes are 1–10,000. Run the command repeatedly on a schedule to clear expired proof, session, delivery, and idempotency state. It is not a full data deletion command or an audit retention policy.

Back up PostgreSQL and preserve the matching deployment identity and key material. Validate recovery, TLS, egress rules, pool saturation, and delivery backlog before exposing the service. See [Security](security.md).
