# 09. Hosted web surfaces and Control auth

This chapter defines the origin, credential, and transport boundaries for the embedded Hosted Auth UI (`/auth/`) and Control Console (`/console/`).

| Surface | Origin and protocol | Authority |
| --- | --- | --- |
| Hosted Auth UI | Auth origin; Runtime interaction, proof, logout, and identity mutation bootstraps and actions | Transaction-specific Runtime browser cookie and CSRF; no Control or Project server key |
| Control Console | Control origin; Control discovery and Control API | Explicit deployment operator credential; no Application session authority |

Runtime browser bootstraps may return protocol data. Keep navigation tied to server-issued destinations and exact registered callback URIs. Treat proof URLs, handoffs, and session credentials as sensitive. Render a supported recovery path when a proof expires or its policy changes. Never turn a magic-link GET into automatic proof consumption.

Control authorization is the deployment-wide bearer. The Console must not invent a separate browser authentication protocol, grant delegated authority, persist operator credentials in browser storage, or send them to Auth or an unrelated origin. Handle one-time secret reveals explicitly and keep their values out of caches, telemetry, and browsing history. Runtime must not import Server API or Control contracts.

Use distinct browser surfaces, maintain same-origin boundaries, and apply product UI requirements in [chapter 12](12-product-ui-and-interaction-design.md).
