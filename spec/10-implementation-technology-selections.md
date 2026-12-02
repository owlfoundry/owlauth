# 10. Implementation technology selections

| Concern | Selection |
| --- | --- |
| Runtime, routing, and service composition | Rust, Tokio, Axum, Tower |
| Durable state and migration verification | PostgreSQL 17 with SQLx |
| Independent reviewed HTTP contracts | Serde DTOs and `utoipa` in `owlauth-types` |
| Optional remote Control adapter | `rmcp` Streamable HTTP |
| Upstream HTTP and webhook transport | `reqwest`, with explicit checked egress |
| SMTP | `lettre` |
| Signing and protected configuration | `owlauth-key-provider` SPI with built-in software custody |
| Operator CLI | Rust, reviewed Control DTOs, endpoint discovery |
| Runtime SDKs | TypeScript Fetch/Web Crypto and Python standard library with zero runtime dependencies; Rust Tokio/reqwest |
| Public documentation | VitePress and Mermaid |

Dependencies must respect the [crate boundaries](02-domain-and-crate-boundaries.md). Public SDKs and the CLI do not depend on the server implementation. The VitePress site serves docs, not an authentication frontend. See [technology decisions](technology/README.md) for constraints behind the storage, frontend, and custody choices.
