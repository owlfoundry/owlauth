# 06. Operations, configuration, and security

The [server configuration reference](../crates/owlauth-server/README.md) lists `OWLAUTH_*` settings and defaults. The deployment has two listener identities and one durable authority. `all` runs both listeners; `auth` runs Runtime and Server API; `control` runs only Control. Separate processes must agree on deployment ID, public auth URL, database, and the key/custody registrations needed for their roles. An Auth readiness success requires both of its serving pools.

## Database and timeouts

Configure individual Runtime, Server, and Control URLs and pool bounds. A common URL is a development fallback. Use a dedicated schema-owner migration URL for `auto` and verify applied history through each enabled serving role. Grant only the tables and operations those roles need. In particular the Server API needs projection/introspection reads and a narrowly scoped server-key usage timestamp update, not user administration. Lock timeout is lower than serving and migration statement limits. Budget total serving connections across all replicas.

Serving pools have a minimum of zero connections. `OWLAUTH_DB_IDLE_TIMEOUT_MS` sets the idle connection lifetime (60,000 ms by default; 1,000–3,600,000 ms).

## Workers and maintenance

`OWLAUTH_WORKER_MODE=embedded` starts drains at startup and falls back to `OWLAUTH_WORKER_IDLE_POLL_SECONDS` (60 seconds by default; 1–3,600) when there is no earlier due work. A signing queue with only stateless custody has no fallback poll. `on_demand` begins without a queue scan and uses only local post-commit notifications and due timers discovered during work. PostgreSQL leases remain authoritative across processes; notification and timer state is local and disposable. Schedule drains for work that survives a process or originates in another process.

`POST /v1/maintenance/drain` is an operator operation. It accepts `max_items` (default 100; 1–1,000 per queue). An `all` process drains Runtime and Control queues; a `control` process drains only signing operations and project deletion. In `auth` or `all`, an optional `OWLAUTH_DRAIN_API_KEY` mounts `POST /internal/maintenance/drain`. The separate bearer authorizes only a Runtime drain (mail and webhooks); the route is outside public Runtime OpenAPI. In split `on_demand` deployments, invoke the Auth drain after Control enqueues webhooks or let periodic scheduling deliver them. Reports count processed attempts or bounded deletion steps and give the earliest scheduled work as UTC RFC 3339. A signing operation that needs operator intervention has no retry deadline.

`POST /v1/maintenance/prune` is an operator operation that uses the Control database role. The server binary also accepts `maintenance prune [--batch-size <N>]`, using the first available Control, Runtime, or common database URL and verifying applied history. Both interfaces default to 1,000 rows per retention class and allow 1–10,000. Grant the pruning role the permissions required by the [retention queries and deletions](04-storage-and-migrations.md).

## Metrics invariants

A process owns one metrics provider and pushes cumulative measurements through standard OTLP/HTTP protobuf, Prometheus Remote Write 1.0, or both. The [server metrics reference](../crates/owlauth-server/README.md#metrics) defines exporter activation, all settings, and the metric catalog. Disabled telemetry creates no reader, timer, or HTTP transport. A stalled or unavailable receiver does not block serving requests. Graceful shutdown uses a five-second telemetry budget after HTTP and worker drains settle.

Metric collection never issues SQL or acquires a database connection. Pool gauges read SQLx connection counts in memory. Request routes come from Axum route templates; unmatched paths and assets use fixed labels. Auth, upstream, delivery, and worker labels come from bounded operation and outcome sets. No metric includes user or session identifiers, Project or Application IDs, email addresses, raw URIs, IP addresses, or credentials. Operator-supplied resource attributes and external labels must also contain only non-secret deployment metadata.

The [bundled Grafana dashboard](../deploy/grafana/README.md) uses the standard Prometheus names and normalized deployment labels for either ingestion path.

## Protected material

| Resource | Authority |
| --- | --- |
| Runtime proof, session, and protected data | `OWLAUTH_RUNTIME_ROOT_KEYS` with domain-separated digests and envelopes |
| Built-in custody handles | `OWLAUTH_CUSTODY_ROOT_KEYS` with independent envelope version |
| Project server-key digests | `OWLAUTH_SERVER_KEY_DIGEST_KEYS` |
| Control HTTP and MCP | `OWLAUTH_CONTROL_API_KEY`, a deployment operator secret |
| Internal Auth drain | `OWLAUTH_DRAIN_API_KEY`, distinct `owl_drain_v1_` bearer scoped to the private drain route |

Configure independent, unpadded base64url 32-byte keys. Rings are ordered `version:key` lists; the first version writes and the others enable reads. Distribute compatible readers before changing writers. Retain a root until persisted rows no longer require it; changing the active version does not rewrite old envelopes or digests. Coordinate operator-key replacement with credential consumers. See [custody](technology/ts-003-key-provider-and-postgresql-custody.md) and [server-key lifecycle](13-server-api-and-project-server-keys.md).

Control provisions Project signing keys independently of root rings. Rotation applies the configured activation delay. New signing and old verification authority have separate lifetimes; expiry and explicit revocation restrict which keys the JWKS publishes and introspection trusts. Offline JWT checks do not provide immediate revocation.

## Network and operational security

- Deploy TLS, strict proxy routing, and separate operator ingress. No browser needs Project server keys. Keep Control credentials out of Runtime and backend application configuration.
- Validate provider, webhook, and SMTP destinations before connecting. Use the checked IP address for connection and preserve the hostname for TLS. Outbound TLS can trust an operator-supplied PEM CA bundle in addition to standard roots. The upstream transport allows an explicit HTTP loopback exception for development; Control still requires HTTPS for provider issuers. Provider discovery, authorization destinations, token exchange, JWKS, and optional UserInfo use the Project origin and CIDR policy. Include the origins for separately hosted endpoints; add a narrow CIDR allowance for private destinations. Outbound CA trust does not replace browser TLS trust. Webhook DNS resolution admits public destinations only, and the pinned HTTP client follows no redirects or ambient proxy. SMTP uses its checked addresses and the configured TLS mode.
- Keep raw credentials, provider responses, tokens, proof URLs, and user payloads out of ordinary logs. Preserve request IDs, sanitized diagnostic codes, and non-secret audit correlation.
- Back up and exercise PostgreSQL restore/PITR together with the matching deployment identity, key versions, and external custody objects where configured. Check Authority URLs, pool readiness, rotations, and delivery backlog after restore.
