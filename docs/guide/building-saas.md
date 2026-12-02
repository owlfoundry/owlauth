# Building a SaaS with OwlAuth

Use one Project when related Applications should share sign-in identities. Use separate Projects when identity or token trust must be isolated. Keep organization memberships, roles, billing, entitlements, and resource authorization in your application database.

## Bind a user to your domain

1. Complete the [Runtime login](sdks.md) and verify the resulting access token in your backend.
2. Use the Project and verified `sub` as your durable user reference. Check `app_id` for routes restricted to an Application.
3. Resolve product membership locally before granting access. Do not use email, a display name, or a matching provider account name as a substitute for membership.

## Read identity state from a backend

The Server API is served by Auth, with a separate Project server key. Use the resource IDs in Server API paths; the Runtime public IDs are used in the login client and JWT audience/application claim. Generate `server.json` with `make openapi` for DTO and route details.

| Method and path (relative to `/v1/projects/{project_id}`) | Purpose |
| --- | --- |
| `GET /users` | Paginated directory |
| `POST /users/lookup` | Resolve a verified passwordless email identity (`email` in the JSON body) |
| `GET /users/{user_id}` | Current user status and revision, including a merge target for a tombstone |
| `GET /applications/{application_id}/users/{user_id}` | Current Application-scoped projection |
| `POST /tokens/introspect` | Check the live access-token decision; accepts `token` and optionally `expected_application_id` |

```sh
curl -fsS -H "Authorization: Bearer $PROJECT_SERVER_KEY" \
  "$AUTH_URL/v1/projects/$PROJECT_ID/users/$USER_ID"
```

Inject the server key into the backend through your secret store; avoid invoking this example on a shared host where command arguments can be inspected. Keep the Control key out of backend application configuration.

## Mirror application projections

Applications select projection fields. Treat projections as display data, not entitlement data. Register a webhook endpoint in Control, run a test delivery, then activate it. Consume `user.projection.created`, `user.projection.updated`, and `user.projection.disabled` as applicable. Use Server API reads to rehydrate current state when needed.

Authenticate the exact request body before parsing it. The `owlauth-webhook-id` header is the event ID; `owlauth-webhook-timestamp` is Unix time in seconds. For each candidate signature in the comma-separated `owlauth-webhook-signature` header, compare `v1=` plus the unpadded base64url HMAC-SHA256 of `timestamp.event_id.raw_body` against your expected value in constant time. Decode the provisioned base64url secret to bytes before using it as the HMAC key. During rotation both secrets can sign the same event. Reject timestamps outside your accepted delivery window.

Deliveries can repeat and may arrive out of order. Deduplicate by event ID; apply projection revisions monotonically for each Project, Application, and user. Acknowledge only after durable processing. Keep identity linkage, merges, and disablement separate from automatic product permission changes.
