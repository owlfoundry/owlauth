---
layout: home
hero:
  name: OwlAuth
  text: Self-hosted authentication for applications
  tagline: Project-scoped sign-in, sessions, and identity data backed by PostgreSQL, with a built-in sign-in UI and admin console.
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
  - title: Project-scoped identity
    details: Related Applications share a user directory. Each Project has its own Ed25519 signing keys and sessions, and supports OIDC, GitHub, and passwordless email sign-in.
  - title: Embedded UI & Control Console
    details: Serve the Hosted Auth UI (/auth/) and Control Console (/console/) directly from the Rust server binary under a strict no-inline CSP.
  - title: Backend Server API & Webhooks
    details: Read current user records and Application projections and check tokens live with a Project server key. Receive signed webhook events when projections change.
  - title: SDKs, CLI & Remote MCP
    details: Integrate Applications with TypeScript, Python, or Rust Runtime SDKs, and automate administration through the discovery-pinned CLI or remote MCP.
---
