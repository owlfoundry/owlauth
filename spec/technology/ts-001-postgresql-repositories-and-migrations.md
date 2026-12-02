# TS-001: PostgreSQL repositories and migrations

**Decision:** Use PostgreSQL 17 with SQLx and one serving pool per surface. PostgreSQL provides durable ownership, row-level fencing, constraints, audit, and leased outboxes. Keeping these in one authority makes state and delivery atomic without requiring a second queue or cache.

Use SQL constraints for local validity, composite foreign keys for Project isolation, and Rust transactions for business rules. Define lock order alongside repository operations and test concurrent proof, session and key revocation paths against PostgreSQL. Keep migrations as history: the v1 baseline creates a clean database; later applied files are append-only, with upgrade and empty-database validation.

Run `auto` with the schema owner and `verify` with restricted serving roles. Run retention explicitly, bounded by indexes, transaction deadlines, and claim fences. See [storage](../04-storage-and-migrations.md) for the relational families and canonical lock order.
