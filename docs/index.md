---
layout: home
hero:
  name: OwlAuth
  text: Self-hosted authentication for applications
  tagline: Project-scoped sign-in, sessions, and identity data backed by PostgreSQL.
  actions:
    - theme: brand
      text: Get started
      link: /guide/getting-started
    - theme: alt
      text: Read the architecture
      link: /guide/architecture
features:
  - title: Project Auth
    details: Share a user directory across related applications. Configure upstream OIDC, GitHub, or passwordless email.
  - title: Backend identity reads
    details: Use a Project server key for current user records, application projections, and token introspection.
  - title: Self-hosted Control
    details: Operate deployments through the embedded Control Console, HTTP API, CLI, or optional remote MCP endpoint.
---

The v1 backend, embedded Hosted Auth UI (`/auth/`), Control Console (`/console/`), Control CLI, and TypeScript, Python, and Rust Runtime SDKs are implemented. OwlAuth remains Beta; the v1 designation describes this architecture, not a stable package or production support promise.
