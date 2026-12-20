# 04. Storage and migrations

[`0001_initial.sql`](../crates/owlauth-server/migrations/0001_initial.sql) is the sole clean v1 baseline. Install it into an empty PostgreSQL 17 database. The v0 schema is not an upgrade source. Once deployed, preserve each applied migration unchanged and append ordered migrations. Test additions both on an empty database and as an upgrade from the deployed v1 history. SQLx applies and verifies history under a shared migration advisory lock. Verification compares exact ordered versions, checksums, and success status without modifying history. Close the direct migration connection rather than returning a potentially locked session to a serving pool.

## Durable relations

| Family | Baseline tables |
| --- | --- |
| Authority and assignments | `projects`, `applications`, `application_publishable_keys`, `provider_configurations`, `application_provider_assignments`, `smtp_configurations` |
| Signing and access | `project_signing_keys`, `signing_key_operations`, `project_server_keys` |
| Identity and projection | `project_users`, `user_identities`, `email_identity_aliases`, `user_merge_tombstones`, `application_user_bindings` |
| Interactive proof | `auth_interactions`, `provider_callback_states`, `email_challenges`, `identity_mutation_intents`, `identity_mutation_slots`, `browser_logout_preparations` |
| Sessions | `project_browser_sessions`, `application_sessions`, `refresh_token_generations` |
| Async delivery | `mail_jobs`, `webhook_endpoints`, `webhook_events`, `webhook_deliveries` |
| Operations | `control_idempotency_records`, `audit_events` |

Composite foreign keys prevent cross-Project links. Ownership-aware uniqueness and partial indexes cover proof identities, live keys/configuration, event fanout, and eligible worker claims. Checks and SQL constraints enforce local shapes; Rust repositories carry cross-row business transitions. Use project-scoped predicates even where a UUID is globally unique. Keep email alias lookup keyed by the Project and supported key versions; encrypted email data and its lookup digest serve different purposes.

Project presentation uses an independent compare-and-swap revision. Browser logout preparations and email challenges can retain a canonical hosted locale. [Hosted presentation](09-hosted-web-surfaces-and-control-auth.md#hosted-presentation-and-locale) defines the presentation contract.

[`0005_application_session_renewal.sql`](../crates/owlauth-server/migrations/0005_application_session_renewal.sql) adds the Application policy, its independent revision, and the nullable Application session snapshot. A missing snapshot identifies a fixed grant. Row and proof ownership remain Project-scoped.

## Transaction discipline

- Session issuance uses shared Project and Application locks before mutable user/session state; Project lifecycle transitions use exclusive authority. When required, lock the signing row before the user, then the Application binding, browser session, Application session, and affected refresh generation. Revalidate snapshots by revision, including the policy revision for opted-in Application sessions. Recheck live expiry after acquiring the session and generation locks before committing a refresh or renewal.
- Identity mutation paths acquire Project authority, affected users in ascending UUID order, then the pending intent and its dependent proofs. For merge, check revisions and conflicts, enforce the cap of 64 distinct Application bindings, and write moves, tombstone, revocations, and projections in one transaction.
- Control mutations fence Project state and revision-sensitive resources in their transaction. Keep idempotency serialization transaction-scoped and commit only safe result data. A staged Project deletion does not imply a physical purge.
- Server API admission and data selection share one database snapshot. Do not split the credential check from a later independently authorized read.
- Persist audit metadata and delivery rows with their governing transaction. External calls must not hold row locks while waiting on network I/O. For external custody or delivery that spans transactions, fence the final state against the original authority and operation.

## Retention

Pruning is an explicit operation, not a schema trigger. Each expiry-ordered bounded batch uses `FOR UPDATE SKIP LOCKED`. Visit dependent rows first and honor live references. Most expired proofs and dead sessions have a 24-hour grace; refresh generation retention and idempotency use their stored deadlines. Terminal webhook deliveries and unreferenced events observe a seven-day retention threshold. Keep the browser revocation anchor while a session references it, even after natural browser expiry. For opted-in grants, keep the current refresh proof through its live deadline plus 24 hours and cap consumed proof retention at 24 hours from consumption. The command preserves live state and audit history. See [operations](06-operations-configuration-and-security.md) for scheduling.
