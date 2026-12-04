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
| `DB_IDLE_TIMEOUT_MS` | `60000` (1,000–3,600,000); serving pools may shrink to zero connections |
| `WORKER_MODE` | `embedded` (default) or `on_demand` |
| `WORKER_IDLE_POLL_SECONDS` | `60` (1–3,600); fallback poll in `embedded` mode |
| `DRAIN_API_KEY` | Optional Auth maintenance bearer: `owl_drain_v1_` followed by a distinct 32-byte unpadded base64url secret |
| `MIGRATION_STATEMENT_TIMEOUT_MS` | `60000` |
| `RUNTIME_ROOT_KEYS`, `CUSTODY_ROOT_KEYS`, `SERVER_KEY_DIGEST_KEYS` | Required independent key rings, each `version:base64url` with 32-byte unpadded keys, comma-separated with the active write version first |
| `CONTROL_API_KEY` | Required in Control mode; `owl_ctrl_v1_` followed by a distinct 32-byte unpadded base64url secret |
| `REQUEST_TIMEOUT_MS`, `EGRESS_TIMEOUT_MS` | `15000`, `5000` |
| `EGRESS_CA_FILE` | Optional PEM CA bundle added to public TLS roots for outbound connections |
| `ALLOW_HTTP_LOOPBACK_PROVIDERS` | `false`; permits loopback HTTP in the upstream transport for development; Control still requires HTTPS issuer URLs |
| `CONTROL_MCP_ENABLED` | `false`; when enabled, Control discovery advertises remote Streamable HTTP MCP |

All enabled PostgreSQL URLs must name the same host, port, and database. Set each serving role separately and use a schema-owner migration role in `auto` mode. Startup verification requires read access to `public._sqlx_migrations`. The database lock timeout must be lower than serving and migration statement timeouts. Both listeners expose `/health` and `/ready`; Auth readiness checks Runtime and Server API pools.

Generate independent roots and operator credentials using a cryptographic random generator. Distribute all retained read versions before switching the active write version. Retain old versions while persisted envelopes or digests still reference them. See [operations](../../spec/06-operations-configuration-and-security.md) for recovery and key custody boundaries.

## Metrics

Metrics are off by default. Set a destination to enable an exporter automatically, or select one explicitly with `OTEL_METRICS_EXPORTER`. OwlAuth collects metrics once and pushes the same cumulative collection to both exporters when both are enabled. OTLP uses HTTP/protobuf. Remote Write uses the Prometheus 1.0 protobuf and raw Snappy compression. OwlAuth does not expose a `/metrics` scrape endpoint.

| Setting | Default and behavior |
| --- | --- |
| `OTEL_SDK_DISABLED` | `false`; use `true` to disable both exporters. |
| `OTEL_METRICS_EXPORTER` | Infer exporters from configured endpoints when unset. Accepts `none`, `otlp`, `prometheus_remote_write`, or `otlp,prometheus_remote_write`. |
| `OTEL_SERVICE_NAME` | `owlauth-server`. |
| `OTEL_RESOURCE_ATTRIBUTES` | Optional comma-separated `key=value` pairs; percent-encode delimiters in values. Supply only non-secret deployment metadata. |
| `OTEL_METRIC_EXPORT_INTERVAL` | `30000` ms, range `5000`–`300000`. |
| `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` | Signal-specific HTTP(S) URL, used verbatim (e.g. `http://otel-collector:4318/v1/metrics`). |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | General HTTP(S) URL; `/v1/metrics` is appended to its path. Defaults to `http://localhost:4318` only when OTLP is selected explicitly and neither URL is set. |
| `OTEL_EXPORTER_OTLP_METRICS_HEADERS`, `OTEL_EXPORTER_OTLP_HEADERS` | Optional comma-separated HTTP `name=value` pairs; percent-encode delimiters in values. Metrics-specific headers take precedence. |
| `OTEL_EXPORTER_OTLP_TIMEOUT` | `10000` ms, range `1000`–`60000`. |
| `OWLAUTH_METRICS_REMOTE_WRITE_URL` | Required to use Remote Write (e.g. `https://prometheus.example.com/api/v1/write`). |
| `OWLAUTH_METRICS_REMOTE_WRITE_BEARER_TOKEN` | Optional Bearer credential. Supply it as a secret, separately from the URL. |
| `OWLAUTH_METRICS_EXTERNAL_LABELS` | Optional comma-separated `key=value` pairs (e.g. `source=example-region`); external labels override resource attributes in Remote Write. Instrument dimensions, `deployment_id`, and the process-instance label remain authoritative. `source` also sets the OTLP resource attribute. |
| `OWLAUTH_METRICS_REMOTE_WRITE_MAX_SAMPLES` | `500` samples per POST, range `10`–`10000`. |
| `OWLAUTH_METRICS_REMOTE_WRITE_TIMEOUT_MS` | `10000` ms for the entire collection, range `1000`–`60000`. |

Endpoints must be HTTP(S) URLs without userinfo or fragments. Use HTTPS for non-local destinations carrying secrets. For Remote Write, resource attributes become labels and names are normalized to Prometheus-compatible ASCII; empty values are omitted. `deployment_id` comes from `OWLAUTH_DEPLOYMENT_ID`. A generated process instance ID keeps cumulative series separate across replicas and restarts; if you provide `service.instance.id` yourself, give every running process a distinct value. Keep external labels descriptive and separate from instrument dimensions. Remote Write retries receiver 5xx responses with backoff within the export timeout. Export failures are reported out of band; the next export collects fresh cumulative values. The writer uses no persistent queue or explicit staleness markers.

Metrics collect **zero SQL queries**. Pool gauges read SQLx's size and idle counters in memory; normal Auth and Control `/ready` requests still check their databases. Disabled telemetry starts no tasks, timers, or HTTP clients. Graceful shutdown flushes after both HTTP and worker drains, with a five-second budget.

### Metric catalog

Names below are Prometheus names. Each `_seconds` histogram produces `_bucket` (including `+Inf`), `_sum`, and `_count` series. Standard OTLP-to-Prometheus translation preserves the same names.

| Metric | Type | Labels / meaning |
| --- | --- | --- |
| `owlauth_info` | Gauge | `mode`, `worker_mode`, `version`; one per serving process. |
| `owlauth_process_start_time_seconds` | Gauge | Unix timestamp for server start. |
| `owlauth_db_pool_connections` | Gauge | `pool` (`runtime`, `server`, `control`), `state` (`in_use`, `idle`, `max`). |
| `owlauth_readiness_checks_total` | Counter | `plane` (`auth`, `control`), `result` (`ok`, `error`). |
| `owlauth_http_requests_total` | Counter | `plane`, bounded `method`, `route` (route template, `assets`, or `unmatched`), `status_class`. |
| `owlauth_http_request_duration_seconds` | Histogram | `plane`, bounded `route_group`. |
| `owlauth_http_requests_in_flight` | Up/down counter | `plane`; ends on completion or cancellation. |
| `owlauth_http_request_timeouts_total` | Counter | `plane`; listener deadline expirations. |
| `owlauth_auth_events_total` | Counter | `flow`, `outcome`; records completed auth steps after request extraction. |
| `owlauth_token_introspections_total` | Counter | `outcome` (`active`, `inactive`, `error`). |
| `owlauth_server_api_auth_total` | Counter | `outcome` (`admitted`, `rejected`). |
| `owlauth_upstream_requests_total` | Counter | `provider_kind`, `operation`, `outcome`; covers OIDC and GitHub operations. |
| `owlauth_upstream_request_duration_seconds` | Histogram | `provider_kind`, `operation`. |
| `owlauth_delivery_attempts_total` | Counter | `channel` (`mail`, `webhook`), `outcome` (`delivered`, `retry`, `failed`, `cancelled`); counts finalized attempts, including cancellations prior to network I/O. |
| `owlauth_delivery_duration_seconds` | Histogram | `channel`; spans processing a claim through its final database update. |
| `owlauth_worker_drain_runs_total` | Counter | `trigger` (`background`, `manual_control`, `manual_auth`), `outcome` (`success`, `error`); background reports each queue pass. |
| `owlauth_worker_items_processed_total` | Counter | `queue` (`mail`, `webhook`, `signing_keys`, `deleting_projects`); counts processed attempts and bounded reconciliation steps. |
| `owlauth_maintenance_prune_rows_total` | Counter | `table`; one label value per retention table, counted after commit. |
| `owlauth_maintenance_prune_duration_seconds` | Histogram | Duration of a complete or failed retention pass. |

The bundled [OwlAuth Overview dashboard](../../deploy/grafana/README.md) includes Grafana import steps, backend setup, and Prometheus datasource configuration.

## Maintenance and contracts

`embedded` workers drain at startup and wake for local writes, due retries, or a fallback poll. `on_demand` workers wait for local writes or timers established while processing live work. Schedule explicit drains for overdue work after scale-down or restarts.

- `POST /v1/maintenance/drain` uses the operator bearer and accepts `{}` or `{"max_items": 100}` (1–1,000 per queue). Control drains all queues in `all` mode and only signing operations and project deletion steps in `control` mode. The report includes processed counts and the earliest known due time, or `null`.
- `POST /internal/maintenance/drain` exists only on Auth when `OWLAUTH_DRAIN_API_KEY` is set. This bearer authorizes the same drain request and report for mail and webhooks only. Schedule both endpoints for split `on_demand` deployments because local notifications do not cross processes. Keep this route private; it is outside Runtime OpenAPI.
- `POST /v1/maintenance/prune` uses the operator bearer and accepts `{}` or `{"batch_size": 1000}` (1–10,000 per retention class). It uses the Control database role. For a separately credentialed job, run:

```sh
owlauth-server maintenance prune --batch-size 1000
```

The retention command uses the first set URL from `OWLAUTH_CONTROL_DATABASE_URL`, `OWLAUTH_RUNTIME_DATABASE_URL`, and `OWLAUTH_DATABASE_URL`. It verifies the schema and emits a JSON count report. Batch sizes are 1–10,000, with a default of 1,000 per class. Schedule this separately from serving and grant the job access to the retention tables.

Run `make openapi` at the repository root for the three independent contracts. The binary also supports `owlauth-server --openapi runtime`, `--openapi server`, and `--openapi control`.

## Implementation map

- Runtime: `http/runtime.rs`, `service/{auth,sessions,identity_mutation}.rs`, `db/{auth,sessions,identities}.rs`, and provider adapters.
- Control and Server API: `http/{control,server,mcp}.rs`, `service/{control,server_api}.rs`, and `db/{control,server_api,audit}.rs`.
- Delivery and retention: `db/outbox.rs`, `service/{mail,webhooks}.rs`, `workers/engine.rs`, and `maintenance.rs`.
- Custody: `crypto::providers` registers the SPI; `signing_key_operations` is for stable external signing operations. Preserve context, provider ID and format, and separate local envelope key versions.

See [storage and migration rules](../../spec/04-storage-and-migrations.md). Run `make check`, `make test`, and `make test-pg` from the repository root for changes to durable behavior.
