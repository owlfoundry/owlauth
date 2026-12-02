# 08. Consistency, resilience, and plane separation

Each serving surface uses its own bounded pool and authorization boundary. PostgreSQL is the single point of serialization for durable ownership, revocation, replay, and delivery. Separation limits contention and credential exposure; it is not physical database isolation, nor is it three independent database authorities.

## Authority under concurrency

| Workflow | Commit fence |
| --- | --- |
| Upstream or SMTP proof | Recheck active Project and owning interaction/slot plus configuration/security revision after the external result. |
| Login and refresh | Check live Project, Application, signing key, user, binding, and session authority before consuming a credential and issuing new state. |
| Link, unlink, merge | Lock users in UUID order, recheck both users, current intent, and proof authority, then commit related updates and events together. |
| Server API reads | Authenticate the key and read business state in one repeatable-read snapshot. The optional usage timestamp touch is best effort after commit. |
| Control changes | Fence the Project and operation revision; store safe audit and idempotency metadata in the mutation transaction. |
| Webhook and mail delivery | Lease durable work, check current authority before send, and finalize only if the claim still owns the work. |

Use [the storage lock discipline](04-storage-and-migrations.md) when adding an operation that crosses owners. Release database locks before outbound I/O. Apply request and dependency timeouts and surface sanitized errors when the authority is unavailable. Never substitute stale successful authentication or configuration from a process-local cache.

## Worker recovery

An outbox records work with the change that created it. Claims use `FOR UPDATE SKIP LOCKED` and replace expired lease tokens on reclaim. Mail and webhook claims each use a two-minute lease. Claims prefer Projects with fewer active leases; the webhook query also considers active endpoint leases. Finalization checks the claim token so an earlier worker cannot finalize a reclaimed delivery. Delivery can be transient, permanent, or ambiguous; retries are bounded and may duplicate an external effect. A replay is a new delivery associated with the prior event, not a new user mutation. The consumer is responsible for deduplication and monotonic projection revisions.

Audit state does not replace the current authoritative row. Retention deletes only eligible records and must preserve live references. Keep queue backlog, readiness, and late retry counts distinguishable from liveness.
