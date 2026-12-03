# Building a SaaS with OwlAuth

OwlAuth verifies user identities and stores Project-scoped profiles and sessions. Your application manages product access and state: waitlists, invite eligibility, organizations, memberships, roles, billing, and resource permissions.

Use one **Project** for Applications that share a user directory and signing trust. Use separate **Projects** to isolate user directories or token audiences.

## 1. Bind a user to your domain

1. Complete the [Runtime login](sdks.md) flow and verify the access token against the Project's JWKS (see [Security](security.md)).
2. Key your local user record by `(project_public_id, sub)`. Check `app_id` on routes restricted to one Application.
3. For web apps, use a **backend-for-frontend (BFF)** to store `pkce_verifier`, `access_token`, and `refresh_token` on the backend. Give the browser an application session cookie with `HttpOnly; Secure; SameSite=Lax`. For native, desktop, or CLI clients, use an OS keychain, serialize refresh calls, and replace both tokens atomically.
4. Authorize each product request against your application's account status, membership, and role records.

## 2. Invite-only access, waitlists, and team invitations

OwlAuth creates a Project user record on the first verified sign-in through OIDC, GitHub, or passwordless email. For invite-only access, track a local account status (`waitlisted` or `active`) and let your application decide when to activate the account:

```mermaid
sequenceDiagram
    participant User
    participant App as Application backend
    participant Auth as OwlAuth Runtime

    opt Arriving via an invite link
        User->>App: Open /invite/{token}
        App->>App: Validate invite & stash token in HttpOnly cookie
    end
    User->>App: Sign in
    App->>Auth: startLogin (OIDC / GitHub / Email)
    Auth-->>App: handoff_code + state (exchange for tokens & /users/me)
    App->>App: Look up local account by (project_public_id, sub)
    alt Existing active member
        App-->>User: Allow into application
    else Valid pending invite (and verified_email matches if email-bound)
        App->>App: Atomically consume invite + activate user & membership
        App-->>User: Allow into application
    else No invite and not yet approved
        App->>App: Record waitlisted account (sub + verified_email)
        App-->>User: Show waitlist screen (block product APIs)
    end
```

Key invariants to enforce in your application:

- **Gate every product route on local access:** OwlAuth issues valid access tokens to waitlisted users. Require `status == "active"` or the relevant workspace membership on product routes. Give `waitlisted` users access only to waitlist status, `/me`, and invite-redemption endpoints.
- **Consume invites atomically:** In one database transaction, consume the invite (`WHERE token_hash = $1 AND consumed_at IS NULL AND expires_at > now()`) and activate the account and membership. The guarded update allows just one concurrent redemption to succeed.
- **Match email-bound invites to `verified_email`:** Before consuming an invite for a specific address, match it against `projection.verified_email` from `/users/me` or the Server API.
- **Activate waitlisted accounts in place:** When an operator approves a waitlisted user or a signed-in waitlisted user redeems an invite, attach the membership and set the existing `(project_public_id, sub)` record to `active`.
- **Rate-limit public sign-in entrypoints:** If passwordless email sign-in is enabled alongside a public waitlist, apply IP rate limiting at your reverse proxy or login-start handler to protect SMTP quota.

## 3. Common application patterns

### Multi-tenant B2B workspaces and RBAC

Store `organizations` and `memberships(project_public_id, user_id, org_id, role)` in your application database under one shared OwlAuth Project. A user can belong to multiple workspaces and hold a different role in each. Use the same invite redemption flow for new and existing users. Use `POST /v1/projects/{project_id}/users/lookup` when an admin wants to check whether an email already belongs to a verified user in the Project.

### Multi-app suite with shared SSO

Register each surface (for example web app, admin portal, and desktop/CLI companion) as its own **Application** inside the same **Project**. The Applications share a user directory and support explicit Project browser-session reuse. Configure `allowed_origins`, `redirect_uris`, enabled sign-in methods, projection fields, and webhook endpoints for each Application:

- Pin `app_id` in JWT verification (or pass `expected_application_id` to token introspection) so tokens issued for one Application cannot be replayed against another Application's backend.
- Use `POST /sessions/logout` to end only the current Application's session, and `POST /browser-logout/prepare` when the user asks to sign out of the shared Project browser session as well.

### High-risk actions and instant revocation

Use offline JWKS verification for ordinary requests: it avoids a network call per request and cannot see session revocations before a token reaches `exp`. For high-risk endpoints (billing changes, API key creation, role escalation, and workspace deletion), call `POST /v1/projects/{project_id}/tokens/introspect` with `expected_application_id` to check live user and session status. Drop local BFF sessions when a `user.projection.disabled` webhook arrives.

### Account linking and merges

When a user needs to attach another sign-in method (`link`), remove one (`unlink`), or consolidate two separate Project users (`merge`), initiate an identity mutation intent through Control, send the user to the returned Hosted Auth UI URL to prove the required slots, and confirm the intent in Control.

On a `merge`, OwlAuth disables the merged-away user (`user.projection.disabled`) and updates the surviving user (`user.projection.updated`). Query `GET /v1/projects/{project_id}/users/{user_id}` to read `status: "merged"` and `merged_into_user_id`, then reassign your local memberships and owned records idempotently to the surviving `user_id`.

## 4. Read identity state with the Server API

Provision a Project server key in the [Control Console](web-surfaces.md) (**Security → Server Keys**) or via CLI (`owlauth server-key create`), store the one-time credential in your backend secret manager, and call the Server API on the Auth listener.

Use **internal resource UUIDs** (`project_id`, `application_id`) in Server API paths. Runtime SDKs and JWT claims use **public IDs** (`owl_prj_...`, `owl_app_...`). Introspection accepts either form of Application ID in `expected_application_id`. Export the full OpenAPI contract with `owlauth-server --openapi server`.

| Method and path (under `/v1/projects/{project_id}`) | Purpose |
| --- | --- |
| `GET /users` | Paginated Project user directory |
| `POST /users/lookup` | Resolve a verified email identity (`{"email": "..."}`) |
| `GET /users/{user_id}` | Current user status, revision, and merge target if merged |
| `GET /applications/{application_id}/users/{user_id}` | Current Application-scoped user projection |
| `POST /tokens/introspect` | Live access-token check (`token` and optional `expected_application_id`) |

```sh
curl -fsS -H "Authorization: Bearer $PROJECT_SERVER_KEY" \
  "$AUTH_URL/v1/projects/$PROJECT_ID/users/$USER_ID"
```

## 5. Sync projections with signed webhooks

Configure projection fields on each Application, then register a webhook endpoint under **Applications → Your App → Webhooks** in the Control Console (or via `owlauth webhook create`), capture the one-time signing secret, run a test delivery, and activate it.

Subscribed events:

- `user.projection.created`
- `user.projection.updated`
- `user.projection.disabled`

Verify every delivery against the raw request body before parsing JSON:

- `owlauth-webhook-id`: event ID (use for idempotency deduplication).
- `owlauth-webhook-timestamp`: Unix timestamp in seconds (reject deliveries outside your tolerance window).
- `owlauth-webhook-signature`: comma-separated candidates formatted as `v1=<unpadded-base64url-hmac-sha256>`.

Compute HMAC-SHA256 using the decoded base64url webhook secret bytes over `"{timestamp}.{event_id}.{raw_body}"` and compare in constant time against each `v1=` signature candidate (two active secrets may sign during secret rotation). Apply projection updates monotonically by revision and rehydrate via `GET /applications/{application_id}/users/{user_id}` whenever needed.
