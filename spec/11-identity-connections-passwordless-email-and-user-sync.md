# 11. Identity connections, passwordless email, and user sync

## Provider and email proof

Provider registrations belong to a Project and may be assigned to individual Applications. The supported kinds are OIDC, GitHub, and Feishu (including Lark). Register the Control-returned callback URI upstream. GitHub uses the provider account identifier. A provider login resolves identity by Project plus upstream issuer and subject; a matching email never links accounts. Fresh proof can update profile data. OwlAuth does not persist upstream access or refresh tokens.

### Upstream OIDC

- Use issuer-bound discovery and a confidential authorization-code client. The server always sends S256 PKCE and nonce. Discovery must advertise S256 by default. An operator who has verified that the provider enforces S256 for this client can allow omitted PKCE metadata for this provider. An advertised list without S256 is incompatible under either policy.
- Token exchange uses `client_secret_basic` or `client_secret_post`. An explicit setting must be compatible with discovery. Automatic selection prefers `client_secret_post` if advertised and uses `client_secret_basic` otherwise when advertised or when the list is omitted. Send the authorization code in one request using the selected method.
- Verify the ID token with an eligible discovered JWK and an advertised asymmetric algorithm: RS256/384/512, PS256/384/512, ES256/384, or EdDSA with Ed25519. A token without `kid` needs one unambiguous eligible key. Validate exact issuer, subject, the configured client as sole audience, matching `azp` if present, nonce, and time claims before accepting proof.
- When the requested `profile` or `email` data is incomplete, OwlAuth may fetch JSON UserInfo using the exchange's Bearer token and the same discovery document. A JSON response with a missing or mismatched `sub` cannot complete the callback. Unavailable or unsupported responses leave ID-token proof usable. An enrichment attempt updates only observed profile values, including when a successful response omits attributes. Email verification requires an address and a boolean `true` from the same source; UserInfo cannot override an explicit ID-token `false` or verify a different address than the one in the ID token. A prior verified email is retained until a new verified email replaces it.
- Control preflight reports discovery, signing-key compatibility, and network-policy diagnostics. It does not perform a client credential check, validate the provider's callback registration, or verify that the provider enforces S256.

Passwordless email requires an enabled Project policy with OTP and/or magic link, an enabled Application assignment for login, and a usable SMTP configuration. Prefer the active Project configuration; otherwise use the active deployment default. A change to the selected SMTP security revision invalidates an in-flight proof. Canonical passwordless email lookup and protected email values remain Project-scoped. A verified upstream email may contribute a projected attribute but does not create a passwordless alias. Maintain keyed aliases for the retained digest versions so a key change cannot silently introduce a duplicate identity.

An email challenge binds the target interaction or mutation slot, method, expiry, and delivery configuration. Record a protected mail job with the challenge in the same transaction. The worker checks the live Project, SMTP ownership and configuration revision before sending. Mail retries are limited to five attempts and bounded by the challenge lifetime. OTP verification consumes a valid current challenge under attempt and expiry limits. Opening a magic link presents an explicit confirmation; a GET alone does not prove identity. Login can transfer to another browser: confirmation requires the challenge-specific transfer cookie, CSRF value, and the proof from the link fragment. Identity mutation confirmation stays bound to the original intent browser cookie and CSRF value. A login transfer cookie does not authorize an identity mutation. Recheck ownership and policy when saving proof; never place raw codes or links in logs.

Mail copy resolves the first supported locale from the challenge `lang`, login interaction `ui_locale` if present, Project default, then `en`. Store the resolved locale and encrypted UTF-8 subject and body when creating the challenge. A magic link carries `?lang` before its secret fragment; bootstrap also uses the stored locale when an email gateway removes the query. The fragment is consumed only by explicit browser confirmation.

### Feishu and Lark

- The `feishu` provider kind accepts `https://open.feishu.cn` or `https://open.larksuite.com`. The issuer selects the region, fixed endpoints, and public brand (`feishu` or `lark`). Preflight checks outbound policy for those endpoints; it does not exchange credentials.
- Send S256 and state. Exchange the code once as a confidential client using the original redirect and PKCE verifier: Feishu uses `accounts.feishu.cn/oauth/v3/token`; Lark uses `open.larksuite.com/open-apis/authen/v2/oauth/token`. A successful exchange yields a Bearer token for the region's `/open-apis/authen/v1/user_info`. That response must succeed and supply a non-empty `open_id`.
- Identity issuer `urn:owlauth:feishu:<region>:<percent-encoded-app-id>` scopes the subject `open_id` to the upstream app. Email fields and `union_id` do not establish verified email or link accounts. If the operator sets `expected_tenant_key`, UserInfo must supply the exact key before the proof is accepted. Omit the field in a Control update to preserve it; send `null` to clear it. Basic sign-in requires no requested scopes. When scopes are configured, the token response must confirm that it granted them all.

## Explicit identity mutation

1. Control creates a bounded link, unlink, or merge intent and returns a hosted proof URL once.
2. Runtime binds the browser to the intent and collects proof in explicit slots. Link proves an existing identity plus the new unbound identity. Unlink proves the specific existing identity being removed. Merge proves an identity for each of the two users.
3. Runtime confirmation revalidates the proofs and marks the intent ready; it returns `pending`. It does not apply an identity mutation.
4. Control confirmation applies the mutation after checking current Project and user revisions, proof authority, ownership, and conflicts. Control can cancel a pending intent. Unlink cannot remove the last identity. Merge locks both users in UUID order, checks the Application binding cap, tombstones the losing user, revokes stale sessions as appropriate, and commits affected projection/event updates with the change.

## Application projections

A projection uses the Application's field allowlist for `display_name`, `picture_url`, `locale`, and `verified_email`. Publish only permitted attributes and increment the projection revision on changes. Projection events identify the Project, Application, and user alongside their application-safe data. Control exposes delivery and event metadata; application backends can rehydrate current projection state through the Server API.

## Webhook delivery protocol

- Endpoint lifecycle: create a draft and capture its secret, send a test, then activate. Define event subscriptions. Use revision-fenced configuration and disablement. Rotation exposes a fresh secret once; the endpoint keeps only current and at most one unexpired previous generation. Another rotation cannot start during that overlap.
- Events: `user.projection.created`, `user.projection.updated`, `user.projection.disabled`, and `webhook.test` for the test flow. Store event and fanout transactionally. A replay references an existing event, retains its event ID, and gets a new delivery row.
- Transport: send JSON via checked egress. `owlauth-webhook-id` is the event UUID; `owlauth-webhook-timestamp` is Unix seconds. Compute HMAC-SHA256 using the decoded secret over ASCII timestamp, `.`, ASCII event ID, `.`, and the exact body bytes. Format `v1=<unpadded-base64url-digest>` in `owlauth-webhook-signature`; append a comma and the previous-secret signature during overlap.
- Classification: 2xx delivers; 408, 425, 429, and 5xx are transient. Other HTTP statuses are terminal. Ambiguous delivery can retry; attempts are bounded to eight. Do not assume exactly-once or ordered delivery.
- Receiver: enforce a timestamp window, compare signatures in constant time before parsing, deduplicate by event ID, and apply projection revision monotonically per Application/user. Return success after durable acceptance.
