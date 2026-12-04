# Deployment

OwlAuth runs as a single Rust binary backed by PostgreSQL 17. Prebuilt container images (`ghcr.io/owlfoundry/owlauth`) target `linux/amd64`; build locally from `Dockerfile` for ARM64 or custom targets. Pin a release tag (such as `ghcr.io/owlfoundry/owlauth:0.4.0`) in production.

## Container modes and health checks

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

Generate a separate 32-byte key for each trust domain:

```sh
key() { openssl rand 32 | openssl base64 -A | tr '+/' '-_' | tr -d '='; }
echo "OWLAUTH_RUNTIME_ROOT_KEYS=1:$(key)"
echo "OWLAUTH_CUSTODY_ROOT_KEYS=1:$(key)"
echo "OWLAUTH_SERVER_KEY_DIGEST_KEYS=1:$(key)"
echo "OWLAUTH_CONTROL_API_KEY=owl_ctrl_v1_$(key)"
```

Each key ring accepts comma-separated `version:base64url` entries with the active writer first. To rotate a ring, deploy the new key as a reader first, promote it to first position on the next rollout, and retain older versions while stored records still reference them. Store all secrets in a secret manager and back up both PostgreSQL and matching key rings together.

## Metrics and Grafana

OwlAuth can push the same cumulative metrics over OTLP/HTTP protobuf, Prometheus Remote Write 1.0, or both. Configuring an endpoint turns on that exporter; without a destination, telemetry does not start a worker or send network traffic. Set `OTEL_SDK_DISABLED=true` or `OTEL_METRICS_EXPORTER=none` to disable metrics explicitly.

| Destination | Minimum setting |
| --- | --- |
| OTLP HTTP receiver | `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT=http://otel-collector:4318/v1/metrics` |
| Prometheus Remote Write 1.0 receiver | `OWLAUTH_METRICS_REMOTE_WRITE_URL=https://prometheus.example.com/api/v1/write` |

Supply any Remote Write bearer through `OWLAUTH_METRICS_REMOTE_WRITE_BEARER_TOKEN` in your secret manager. Name each source with `OTEL_RESOURCE_ATTRIBUTES=source=example-region` or `OWLAUTH_METRICS_EXTERNAL_LABELS=source=example-region`. The default export interval is 30 seconds (`OTEL_METRIC_EXPORT_INTERVAL=30000`). See the [server metrics reference](https://github.com/owlfoundry/owlauth/blob/main/crates/owlauth-server/README.md#metrics) for all timeouts, headers, limits, and metric labels.

Metric collection runs zero SQL queries, including for PostgreSQL pool gauges. It does not wake an idle database. `/ready` is separate and still queries the database. Allow the process five seconds to export final metrics after HTTP and worker drains on shutdown.

Import the [OwlAuth Overview dashboard](https://github.com/owlfoundry/owlauth/blob/main/deploy/grafana/README.md) for HTTP traffic, authentication, upstream and delivery outcomes, pool pressure, and retention metrics. The import guide covers Prometheus resource-label promotion when receiving OTLP directly.

## Workers and scheduled maintenance

`OWLAUTH_WORKER_MODE=embedded` (default) drains queues at startup, after local writes, and when retries come due. Empty queues fall back to a poll every `OWLAUTH_WORKER_IDLE_POLL_SECONDS` (default 60, range 1–3,600). Software-only signing custody does not need an idle signing queue poll. Serving pools can shrink to zero idle connections after `OWLAUTH_DB_IDLE_TIMEOUT_MS` (default 60,000 ms, range 1,000–3,600,000 ms).

Set `OWLAUTH_WORKER_MODE=on_demand` for deployments that scale to zero. Workers react to local queue writes and time retries they discover while running, but do not scan queues at startup or poll empty queues. Schedule an external alarm or periodic drain to recover overdue work after restarts or scale-down. Use inexpensive `/health` probes where the platform permits; `/ready` checks PostgreSQL and can keep a serverless database active if called frequently.

| Deployment | Drain requests |
| --- | --- |
| `all` | `POST /v1/maintenance/drain` on Control drains mail, webhooks, signing operations, and project deletion. |
| Split `auth` and `control` | Call Control for signing operations and project deletion, and `POST /internal/maintenance/drain` on Auth for mail and webhooks. In `on_demand`, trigger Auth's endpoint for webhooks enqueued by Control or let the scheduled Auth drain pick them up. |

Control uses the operator bearer. The Auth route is mounted only when `OWLAUTH_DRAIN_API_KEY` is set to `owl_drain_v1_` followed by a distinct unpadded base64url 32-byte secret. Send it as the Auth route's bearer, restrict this route to scheduler ingress, and keep it out of browser configuration. Never provision the Control operator bearer in the split Auth process.

Send `{}` for the default of 100 items per queue, or set `max_items` (1–1,000). The report gives per-queue counts and `next_due_at`, an RFC 3339 UTC timestamp or `null`. Use the timestamp to schedule another drain; a past timestamp can indicate a remaining batch. Keep periodic recovery even when an alarm scheduler can use the timestamp. If a drain exceeds the request timeout, OwlAuth stops claiming more work and finishes the items already claimed. Retry the request; use a smaller batch when drains regularly exceed the timeout.

Schedule `POST /v1/maintenance/prune` on Control or use a standalone database job:

```sh
owlauth-server maintenance prune --batch-size 1000
```

Prune defaults to 1,000 rows per retention class (`batch_size`: 1–10,000) and reports deleted counts. Grant the role used by pruning the required retention-table read and delete permissions. The standalone command verifies schema history and uses the first set URL from `OWLAUTH_CONTROL_DATABASE_URL`, `OWLAUTH_RUNTIME_DATABASE_URL`, and `OWLAUTH_DATABASE_URL`. See [Security](security.md) for credential and network boundaries.
