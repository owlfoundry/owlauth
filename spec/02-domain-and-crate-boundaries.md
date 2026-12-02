# 02. Domain and crate boundaries

| Domain | Owns | Exposes |
| --- | --- | --- |
| Runtime | Login interactions, upstream callbacks, email proofs, browser and Application sessions, refresh generations, public JWKS | Project Auth and browser protocol |
| Server API | Project key admission and backend read model | Current directory, Application projections, and access-token introspection |
| Control | Project and Application configuration, provider/SMTP assignment, identity and session administration, signing and server keys, webhook configuration, audit | Operator HTTP, CLI, and remote MCP |
| Delivery | Durable mail and webhook claims, deadlines, and outcomes | External SMTP and HTTPS delivery; Control views of webhook metadata |
| Custody | Key provisioning/signing and configuration-secret sealing/opening | Provider-neutral SPI with version-qualified handles |

Project-owned resources join on the Project ID as well as the local identifier. Applications add their own binding for redirects, token consumption, projections, and webhook delivery. Do not authenticate an Application as a Project server key holder or infer cross-Project authority from a globally unique ID.

## Source ownership

- [`owlauth-types`](../crates/owlauth-types/) owns reviewed public HTTP DTOs and three separately exported OpenAPI documents. Shared schema generation does not entitle one surface to another surface's types or routes.
- [`owlauth-key-provider`](../crates/owlauth-key-provider/) defines custody contracts, including typed contexts and provisioning semantics. It does not own the database or product workflow.
- [`owlauth-server`](../crates/owlauth-server/) composes listeners, repositories, services, custody adapters, and workers. Keep transport admission at the HTTP boundary and project-scoped transactions in the service and repository layers.
- [`owlauth-cli`](../crates/owlauth-cli/) consumes public Control DTOs and HTTP. It has no database or server implementation dependency.
- [`sdks/`](../sdks/spec/README.md) implements Runtime transport and protocol in three independent packages. Server API uses OpenAPI directly; no official Server API SDK is supplied.

Browser surfaces use only the appropriate public Runtime or Control contracts. Internal Rust services, PostgreSQL credentials, and provider secrets are not frontend dependencies.

Next: [Runtime security invariants](03-project-auth-flows-and-security-invariants.md).
