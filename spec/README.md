# OwlAuth v1 specification

This specification records the architecture and invariants of OwlAuth v1. The Rust public DTOs own the exact HTTP wire contract; the baseline SQL owns the physical PostgreSQL schema. The browser chapters define the surface boundaries and UX invariants for the embedded Hosted Auth UI (`/auth/`) and Control Console (`/console/`). Read the [public guides](../docs/index.md) for integration instructions and the [SDK specification](../sdks/spec/README.md) for language-neutral client behavior.

| Chapter | Responsibility |
| --- | --- |
| [01. System context and goals](01-system-context-and-goals.md) | Product, trust model, and deployment scope |
| [02. Domain and crate boundaries](02-domain-and-crate-boundaries.md) | Logical ownership and dependency direction |
| [03. Project Auth flows and security](03-project-auth-flows-and-security-invariants.md) | Login, browser proofs, and sessions |
| [04. Storage and migrations](04-storage-and-migrations.md) | Baseline schema, transactions, and retention |
| [05. HTTP contracts](05-http-contract-and-surface-boundaries.md) | API routing, credentials, and errors |
| [06. Operations and security](06-operations-configuration-and-security.md) | Deployment, keys, operators, and recovery |
| [07. CLI and MCP](07-cli-and-mcp-boundaries.md) | Remote Control adapters |
| [08. Consistency and resilience](08-consistency-resilience-and-plane-separation.md) | Commit fences, workers, and failure semantics |
| [09. Hosted web and Control auth](09-hosted-web-surfaces-and-control-auth.md) | Browser surface contracts |
| [10. Technology selections](10-implementation-technology-selections.md) | Implementation choices |
| [11. Identity and user sync](11-identity-connections-passwordless-email-and-user-sync.md) | Proof, mutation, projection, and delivery |
| [12. UI and interaction design](12-product-ui-and-interaction-design.md) | Browser UX and interaction invariants |
| [13. Server API and keys](13-server-api-and-project-server-keys.md) | Project backend reads and admission |

[Technology decisions](technology/README.md) cover PostgreSQL, the browser boundary, and key custody.
