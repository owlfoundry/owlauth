---
layout: home
hero:
  name: OwlAuth
  text: Self-hosted authentication for applications
  tagline: Project-scoped sign-in, embedded UI and admin console, sessions, and identity data backed by PostgreSQL.
  image:
    src: /favicon.svg
    alt: OwlAuth
  actions:
    - theme: brand
      text: Get started
      link: /guide/getting-started
    - theme: alt
      text: Explore UI & Console
      link: /guide/web-surfaces
    - theme: alt
      text: Architecture
      link: /guide/architecture
features:
  - title: Project Auth
    details: Share one user directory across related Applications with isolated Ed25519 signing keys, sessions, and OIDC, GitHub, or passwordless email sign-in.
  - title: Embedded UI & Control Console
    details: Serve the Hosted Auth UI (/auth/) and Control Console (/console/) directly from the Rust server binary under a strict no-inline CSP.
  - title: Backend Server API & Webhooks
    details: Query current user records, Application projections, and live token introspection with Project server keys, and consume signed webhook events.
  - title: SDKs, CLI & Remote MCP
    details: Integrate Applications with TypeScript, Python, or Rust Runtime SDKs, and automate administration through the discovery-pinned CLI or remote MCP.
---
