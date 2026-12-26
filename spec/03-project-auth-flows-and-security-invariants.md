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

An Application can supply `provider_key` to bypass the hosted method picker. Runtime resolves the key against active providers assigned to that Application and seals the provider ID and security revision. An HTML navigation validates the bootstrap handle or existing interaction cookie, rechecks the pinned provider, and redirects directly to its authorization URL. The first binding and one-use upstream callback state commit together. A pinned interaction allows neither another provider, email, nor browser session reuse. Runtime rejects speculative prefetch at both bootstrap and the upstream callback without binding the browser or changing callback state.

Runtime cancels a valid pinned interaction whose provider is stale or unavailable and returns `provider_unavailable` to the registered Application. For a live upstream callback, Runtime validates the state, Project/Application/provider/interaction, browser binding and registered redirect before consuming the state. On login failure it closes the interaction in the transaction that authorizes the error return: `access_denied` for upstream cancellation, `provider_unavailable` for unavailable proof verification, or `provider_error` for other upstream or proof failures. Error returns carry the original Application state and no handoff. Identity mutations do not use this login redirect.

### Terminal recognition

For 20 minutes after the ten-minute login deadline, a bound browser can receive `error=expired` and the original Application state from an expired `started` login. Runtime checks the current Project, Application, selected provider (when applicable), their security revisions, and the exact registered redirect. Bootstrap requires the original handle digest and the interaction cookie, and refuses the expiry redirect once an upstream callback has been consumed. Without a pinned provider or a retained callback, bootstrap requires the original provider set to remain verifiable; deleting a provider can also remove its callback. Callback requires the upstream state digest, the interaction cookie, and unused callback state. A request that claimed the callback while live can report expiry if provider I/O outlasts the deadline and the same authority still matches after I/O. Other requests cannot use that claim. Recognition grants no proof or handoff authority and makes no durable changes.

Only an exchanged handoff marks an interaction `consumed`. A verified browser revisit of that terminal interaction within the recognition window renders a neutral login-ended page, with no Application redirect or new credentials. A consumed upstream callback alone does not establish completion. Invalid, mismatched, or out-of-window requests use the ordinary HTTP error.

## Browser proof lifetime

Login interactions last ten minutes and the issued handoff lasts 90 seconds. Email challenges last five minutes; transfer expiry is capped by the challenge expiry. Browser logout preparation lasts at most 60 seconds and cannot outlive the Application session. These expiry checks run when consuming authority; pruning is not what makes an expired proof invalid.

Runtime issues host-only `HttpOnly`, `SameSite=Lax` cookies with operation-specific paths and uses `Secure` for HTTPS. The interaction cookie has `Max-Age=1800` at `/auth` and `/projects/{project}/auth/callback` for terminal recognition, and `Max-Age=600` at `/v1/projects/{project}/auth/interactions/{id}`. The server enforces both deadlines independently of cookie age. Browser mutations require the configured Auth Origin; reject a conflicting `Sec-Fetch-Site` and verify the cookie and CSRF together. Do not use the cookie as an Application backend credential.

## Token and session behavior

The Project browser session provides proof for explicit browser reuse. An Application session is separately bound to one Project, Application, user, and browser session. The server caps access token expiry against session expiry. Application logout revokes the Application session. Browser logout starts with an authenticated preparation and completes through a browser-bound confirmation, revoking the browser authority used for reuse.

Access tokens are signed Ed25519 JWTs. The issuer is the Auth base URL plus `/projects/{project_public_id}`; audience is the Project public ID; `sub` is the Project user UUID; `app_id` is the Application public ID; and `sid` identifies the Application session. Clients pin issuer, audience, algorithm, time window, and Application as appropriate. The Project JWKS supplies currently publishable verification keys. Offline verification cannot check subsequent database revocation.

Refresh uses a rotating opaque credential containing a session, generation, and secret. The database validates the digest under the stored key version. A successful transaction consumes the current generation and installs its successor. A proven reuse of a retained consumed generation revokes the session even if issuance raced a signing-key rotation; a wrong credential must not trigger revocation. Callers serialize refresh and replace access and refresh tokens together. Never promise a retry after an ambiguous network result.

### Application session policy

Fixed expiry is the default, including existing sessions after upgrade. An Application can opt in to explicit activity renewal for new sessions by setting an idle window. Explicit idle and total durations accept 60 through 31,536,000 seconds. The total lifetime defaults to the Project Application-session TTL; an operator can specify an Application maximum of at least the idle window or explicitly choose no total maximum. The server snapshots the idle window, policy revision, and optional absolute deadline at issuance. The deadline starts at the earlier of the idle deadline and the absolute deadline, when present. If the total lifetime is no longer than the idle window, there is no room to extend the deadline.

Ordinary refresh rotates proof without extending the deadline. Explicit renewal on user activity uses the same refresh credential and atomic rotation. A successful renewal sets the deadline to the earlier of the activity time plus the idle window and the absolute deadline, without moving an existing deadline backward. Renewal preserves the session ID and authentication time. Reject an expired or revoked grant; check expiry again after acquiring the live session and refresh-generation locks. An access token alone cannot renew a session.

For an opted-in grant, the original browser row remains a revocation anchor after natural browser expiry. Application use and introspection still require a matching, unrevoked anchor and live Project, Application, user, and binding authority. Renewal does not extend the Project browser session or allow reuse of expired browser proof. Hosted browser logout still requires the live browser session; if it has expired, use Application logout. Changing the Application session policy invalidates previous opted-in grants for that Application; a fixed grant retains its original behavior.

## Final fences

Before publishing authorization-dependent results, recheck live Project, Application, user, browser session, binding, and signing authority as required by the operation. Security revisions invalidate stale proof and issuance snapshots. Keep credentials and proof links out of logs, error bodies, and audit records.

See [transactions](04-storage-and-migrations.md) and [live introspection](13-server-api-and-project-server-keys.md).
