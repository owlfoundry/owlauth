# 11. Identity connections, passwordless email, and user sync

## Provider and email proof

Provider registrations belong to a Project and may be assigned to individual Applications. The supported kinds are OIDC and GitHub. Register the Control-returned callback URI upstream. OIDC checks issuer-bound metadata, signature, audience, nonce, and time claims; use verified claims for identity. GitHub uses the provider account identifier. A provider login resolves identity by Project plus upstream issuer and subject; a matching display email is not authority to link two accounts. Fresh proof can update profile data; OwlAuth does not persist upstream access or refresh tokens for background synchronization.

Passwordless email requires an enabled Project policy with OTP and/or magic link, an enabled Application assignment for login, and a usable SMTP configuration. Prefer the active Project configuration; otherwise use the active deployment default. A change to the selected SMTP security revision invalidates an in-flight proof. Canonical passwordless email lookup and protected email values remain Project-scoped. A verified upstream email may contribute a projected attribute but does not create a passwordless alias. Maintain keyed aliases for the retained digest versions so a key change cannot silently introduce a duplicate identity.

An email challenge binds the target interaction or mutation slot, method, expiry, and delivery configuration. Record a protected mail job with the challenge in the same transaction. The worker checks the live Project, SMTP ownership and configuration revision before sending. Mail retries are limited to five attempts and bounded by the challenge lifetime. OTP verification consumes a valid current challenge under attempt and expiry limits. Opening a magic link yields a transfer step; it does not by itself prove identity or authenticate an unrelated browser. Transfer state belongs to the challenge, and proof confirmation still requires the original browser authority. Recheck ownership and policy when saving proof; never place raw codes or links in logs.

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
