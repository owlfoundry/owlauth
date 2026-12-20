# 13. Server API and Project server keys

The Server API is an OpenAPI-only backend read model on Auth. It uses UUID resource IDs in paths and accepts only a Project server key. Do not expose it via browser CORS, Runtime SDKs, or Control MCP. Responses are private and non-cacheable. Control manages server keys but does not grant its operator bearer access to the Server API.

## Read model

| Operation | Contract |
| --- | --- |
| Directory list | Current user rows, ordered by creation time and ID, paginated with an opaque cursor. |
| Verified email lookup | POST a body, normalize the address, look up Project/version-bound passwordless aliases, and return a user record, not the address. A provider-reported verified profile email alone does not create an alias. |
| User by ID | Current user record or merge tombstone with a surviving user reference. |
| Application projection | Current Application/user binding and revision with configured optional attributes; missing binding is not inferred from another Application. |
| Introspection | Verify a Project access token's signing key, signature, issuer, audience, time, and active session state in the same admission snapshot. |

`expected_application_id`, if provided for introspection, may match the Application UUID or the public `app_id`. Inactive introspection returns only `{ "active": false }`. An active result contains Project, Application, user and session IDs and issue/expiry timestamps, not the raw token or claims blob. Authentication failure is distinct from a validly authorized request checking an inactive token. Pagination lists current users, not tombstones; request the known losing ID to resolve a merge.

Introspection applies the [Application session policy](03-project-auth-flows-and-security-invariants.md#application-session-policy). For an opted-in grant, natural browser expiry does not end the Application session. The browser row must still match its saved revision and remain unrevoked, and the Application policy revision and remaining session authority must be current.

## Credential lifecycle

Control lists, reads, creates, and revokes keys. At most ten unrevoked keys may coexist per Project. Creation returns `owl_sk_v1_<key-id>.<secret>` once. Persist only display metadata, a versioned credential digest, and timestamps; never persist the bearer or recover it through list, read, or idempotency replay. Creation uses the active digest version; admission selects the stored version and checks the Project/key-bound digest in constant time.

Coordinate rotation by creating a replacement, storing it securely, switching backend consumers, verifying access, and revoking the old key. Revocation and disabled Projects reject new snapshots; a read already admitted can finish against that snapshot. Usage timestamps are throttled (15 minutes) and best effort after the read commits, never an extra authorization decision.
