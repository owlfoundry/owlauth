# 03. Project Auth flows and security invariants

## Login

```mermaid
sequenceDiagram
    participant App as Application
    participant Browser
    participant Auth as Runtime
    participant Provider as Upstream provider or email
    App->>Auth: Start with Application, redirect, PKCE challenge, state
    Auth-->>App: Hosted interaction URL
    App->>Browser: Navigate
    Browser->>Auth: Bootstrap and prove identity
    Auth->>Provider: Start selected upstream or email flow
    Provider-->>Auth: Proof by callback or browser confirmation
    Auth-->>Browser: Navigate to the registered Application callback
    Browser-->>App: Handoff code and original state
    App->>Auth: Exchange handoff code and matching verifier
    Auth-->>App: Access and refresh tokens
```

1. Resolve the active Project and Application using public IDs and the Application publishable key. Validate the exact registered redirect. Bind the interaction to configuration/security revisions and a deadline.
2. Bootstrap the hosted interaction. Bind browser mutations to the interaction cookie and CSRF value. Offer only allowed active methods. Reusing a Project browser session is an explicit browser action with live policy and session checks.
3. Explicit provider selection creates one-use upstream callback state, distinct from Application state. Bind the proof to the original callback URI, browser or mutation slot, and current Project/provider revisions. Upstream OIDC uses confidential authorization code exchange with S256 PKCE, state, and nonce. See the [upstream OIDC profile](11-identity-connections-passwordless-email-and-user-sync.md#upstream-oidc) for metadata and identity proof requirements. Built-in Feishu and Lark use S256 and state with their fixed regional OAuth and user information endpoints. For email proof, the challenge, interaction or slot, and selected SMTP security revision must agree. See [identity and delivery](11-identity-connections-passwordless-email-and-user-sync.md).
4. Mint a short-lived, one-use handoff bound to the original Project/Application and PKCE S256 challenge. Append `handoff_code` and `state` to the registered Application redirect. An upstream provider `code` is never an Application code.
5. Verify Project/Application ownership and the PKCE verifier, then consume the handoff and create the Application session in one commit. PostgreSQL stores versioned digests rather than plaintext proof credentials. The Application validates callback URL and state before exchanging.

An Application can supply `provider_key` at login start to bypass the hosted method picker. Runtime resolves the exact key against active providers assigned to that Application and seals the provider ID and security revision. A pinned interaction can select only that provider; email and browser session reuse are unavailable. A stale or unavailable provider requires a new login. Browser selection, upstream callback proof, and the original Application state and PKCE fences remain unchanged.

## Browser proof lifetime

Login interactions last ten minutes and the issued handoff lasts 90 seconds. Email challenges last five minutes; transfer expiry is capped by the challenge expiry. Browser logout preparation lasts at most 60 seconds and cannot outlive the Application session. These expiry checks run when consuming authority; pruning is not what makes an expired proof invalid.

Runtime issues host-only `HttpOnly`, `SameSite=Lax` cookies with operation-specific paths and uses `Secure` for HTTPS. Browser mutations require the configured Auth Origin; reject a conflicting `Sec-Fetch-Site` and verify the cookie and CSRF together. Do not use the cookie as an Application backend credential.

## Token and session behavior

The Project browser session provides proof for explicit browser reuse. An Application session is separately bound to one Project, Application, user, and browser session. The server caps access token expiry against session expiry. Application logout revokes the Application session. Browser logout starts with an authenticated preparation and completes through a browser-bound confirmation, revoking the browser authority used for reuse.

Access tokens are signed Ed25519 JWTs. The issuer is the Auth base URL plus `/projects/{project_public_id}`; audience is the Project public ID; `sub` is the Project user UUID; `app_id` is the Application public ID; and `sid` identifies the Application session. Clients pin issuer, audience, algorithm, time window, and Application as appropriate. The Project JWKS supplies currently publishable verification keys. Offline verification cannot check subsequent database revocation.

Refresh uses a rotating opaque credential containing a session, generation, and secret. The database validates the digest under the stored key version. A successful transaction consumes the current generation and installs its successor. A proven reuse of a retained consumed generation revokes the session even if issuance raced a signing-key rotation; a wrong credential must not trigger revocation. Callers serialize refresh and replace access and refresh tokens together. Never promise a retry after an ambiguous network result.

## Final fences

Before publishing authorization-dependent results, recheck live Project, Application, user, browser session, binding, and signing authority as required by the operation. Security revisions invalidate stale proof and issuance snapshots. Keep credentials and proof links out of logs, error bodies, and audit records.

See [transactions](04-storage-and-migrations.md) and [live introspection](13-server-api-and-project-server-keys.md).
