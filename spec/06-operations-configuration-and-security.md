# 06. Operations, configuration, and security

The [server configuration reference](../crates/owlauth-server/README.md) lists `OWLAUTH_*` settings and defaults. The deployment has two listener identities and one durable authority. `all` runs both listeners; `auth` runs Runtime and Server API; `control` runs only Control. Separate processes must agree on deployment ID, public auth URL, database, and the key/custody registrations needed for their roles. An Auth readiness success requires both of its serving pools.

## Database and timeouts

Configure individual Runtime, Server, and Control URLs and pool bounds. A common URL is a development fallback. Use a dedicated schema-owner migration URL for `auto` and verify applied history through each enabled serving role. Grant only the tables and operations those roles need. In particular the Server API needs projection/introspection reads and a narrowly scoped server-key usage timestamp update, not user administration. Lock timeout is lower than serving and migration statement limits. Budget total serving connections across all replicas.

The server binary accepts `maintenance prune [--batch-size <N>]`. The default is 1,000 and valid values are 1–10,000. It uses the first available Control, Runtime, or common database URL and verifies schema history; give the scheduled job just the grants needed for the retention queries and deletions. Read the JSON counts and monitor overdue work. [Retention semantics](04-storage-and-migrations.md) define the eligible rows.

## Protected material

| Resource | Authority |
| --- | --- |
| Runtime proof, session, and protected data | `OWLAUTH_RUNTIME_ROOT_KEYS` with domain-separated digests and envelopes |
| Built-in custody handles | `OWLAUTH_CUSTODY_ROOT_KEYS` with independent envelope version |
| Project server-key digests | `OWLAUTH_SERVER_KEY_DIGEST_KEYS` |
| Control HTTP and MCP | `OWLAUTH_CONTROL_API_KEY`, a deployment operator secret |

Configure independent, unpadded base64url 32-byte keys. Rings are ordered `version:key` lists; the first version writes and the others enable reads. Distribute compatible readers before changing writers. Retain a root until persisted rows no longer require it; changing the active version does not rewrite old envelopes or digests. Coordinate operator-key replacement with credential consumers. See [custody](technology/ts-003-key-provider-and-postgresql-custody.md) and [server-key lifecycle](13-server-api-and-project-server-keys.md).

Control provisions Project signing keys independently of root rings. Rotation applies the configured activation delay. New signing and old verification authority have separate lifetimes; expiry and explicit revocation restrict which keys the JWKS publishes and introspection trusts. Offline JWT checks do not provide immediate revocation.

## Network and operational security

- Deploy TLS, strict proxy routing, and separate operator ingress. No browser needs Project server keys. Keep Control credentials out of Runtime and backend application configuration.
- Validate provider, webhook, and SMTP destinations before connecting. Use the checked IP address for connection and preserve the hostname for TLS. Outbound TLS can trust an operator-supplied PEM CA bundle in addition to standard roots. The upstream transport allows an explicit HTTP loopback exception for development; Control still requires HTTPS for provider issuers. Provider requests can use the Project origin and CIDR policy. Webhook DNS resolution admits public destinations only, and the pinned HTTP client follows no redirects or ambient proxy. SMTP uses its checked addresses and the configured TLS mode.
- Keep raw credentials, provider responses, tokens, proof URLs, and user payloads out of ordinary logs. Preserve request IDs, sanitized diagnostic codes, and non-secret audit correlation.
- Back up and exercise PostgreSQL restore/PITR together with the matching deployment identity, key versions, and external custody objects where configured. Check Authority URLs, pool readiness, rotations, and delivery backlog after restore.
