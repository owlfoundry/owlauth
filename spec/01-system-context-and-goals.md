# 01. System context and goals

OwlAuth authenticates users and supplies Project-scoped identity information. One self-hosted deployment can serve multiple Projects. One Project owns a shared user directory and signing trust for multiple Applications. Use separate Projects for independently trusted user directories or token audiences. A Project's optional `belongs_to` label is operator metadata for filtering; it does not establish a tenancy or permission boundary.

An Application defines its public integration key, exact allowed origins and redirect URIs, available sign-in methods, and optional user projection fields. Project user IDs are stable identity references; use them with the Project identity when recording product memberships. Email and upstream profile fields are attributes, not product authorization. Applications own billing, organizations, user permissions, and the sessions they establish for their own framework.

## Topology

```mermaid
flowchart LR
    Browser[User browser or Application] --> Auth[Auth listener]
    Backend[Application backend] --> Auth
    Operator[Control client] --> Control[Control listener]
    Auth --> Runtime[Runtime router]
    Auth --> Server[Server API router]
    Control --> Admin[Control router]
    Runtime --> PG[(PostgreSQL authority)]
    Server --> PG
    Admin --> PG
```

- Auth runs Runtime and Server API together. Their credential types, pools, read authority, and browser policies are distinct.
- Control administers the whole deployment. Expose it to operators, not as part of the Application API. Control HTTP, CLI, and MCP use the same operator authority.
- PostgreSQL is the system of record; process memory and browser cookies do not replace durable ownership or replay checks.
- OwlAuth is an upstream OAuth/OIDC client. Its downstream Application protocol is the OwlAuth Runtime handoff, not a general OAuth/OIDC authorization server.

## v1 scope

The v1 backend routes and workers, embedded Hosted Auth UI (`/auth/`) and Control Console (`/console/`), Control CLI, and official Runtime SDKs are implemented. The v1 baseline assumes a new database. Beta artifacts do not imply a stable interface or managed support commitment.

Next: [domain and crate boundaries](02-domain-and-crate-boundaries.md).
