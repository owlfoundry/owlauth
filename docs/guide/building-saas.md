# Building a SaaS with OwlAuth

Group related Applications under one Project when they share a user directory; create separate Projects when identity or token trust should be isolated. Store organization memberships, roles, billing, and resource permissions in your application database keyed by OwlAuth's Project ID and verified `sub`.

## 1. Bind a user to your domain

1. Complete the [Runtime login](sdks.md) flow and verify the access token against the Project's JWKS (see [Security](security.md)).
2. Key your local user record by `(project_public_id, sub)`. Check `app_id` on routes restricted to one Application.
3. Authorize every request against your local membership and role records.

## 2. Read identity state with the Server API

Provision a Project server key in the [Control Console](web-surfaces.md) (**Security → Server Keys**) or via CLI (`owlauth server-key create`), store the one-time credential in your backend secret manager, and call the Server API on the Auth listener.

Server API paths and `expected_application_id` use **internal resource UUIDs** (`project_id`, `application_id`), whereas Runtime SDKs and JWT claims use public IDs (`owl_prj_...`, `owl_app_...`). Export the full OpenAPI contract with `owlauth-server --openapi server`.

| Method and path (under `/v1/projects/{project_id}`) | Purpose |
| --- | --- |
| `GET /users` | Paginated Project user directory |
| `POST /users/lookup` | Resolve a verified email identity (`{"email": "..."}`) |
| `GET /users/{user_id}` | Current user status, revision, and merge target if merged |
| `GET /applications/{application_id}/users/{user_id}` | Current Application-scoped user projection |
| `POST /tokens/introspect` | Live access-token check (`token` and optional `expected_application_id` UUID) |

```sh
curl -fsS -H "Authorization: Bearer $PROJECT_SERVER_KEY" \
  "$AUTH_URL/v1/projects/$PROJECT_ID/users/$USER_ID"
```

## 3. Sync projections with signed webhooks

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
