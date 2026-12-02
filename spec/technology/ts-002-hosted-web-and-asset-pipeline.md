# TS-002: Hosted web boundaries

**Decision:** Keep the Hosted Auth UI on Auth and the Control Console on Control. Build each frontend against its own reviewed OpenAPI contract from `owlauth-types`. Share presentation code only where that does not mix origin, credential, transport, or capability boundaries. Do not make generated clients authoritative over Rust DTOs.

The v1 frontends are being rebuilt. No generated web asset shape or frontend build target is part of the v1 API contract. VitePress serves public documentation separately from both applications. See [browser surfaces](../09-hosted-web-surfaces-and-control-auth.md) and [interaction design](../12-product-ui-and-interaction-design.md).
