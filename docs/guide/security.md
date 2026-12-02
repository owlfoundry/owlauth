# Security

## Keep credentials on their own surfaces

- Runtime publishable keys identify an Application. They are public and cannot authorize Server API or Control calls. Treat PKCE verifiers, handoff codes, session tokens, and proof URLs as secrets.
- A Project server key grants backend reads and introspection within its Project. Store it in a backend secret store. Capture it when created and revoke it when retired or exposed.
- The Control operator key has deployment-wide authority, including over remote MCP if enabled. Keep it out of user browsers, source code, logs, and model contexts that do not require that authority.

Register exact Application origins and redirects. Bind the pending login transaction to the browser/application session, validate the full callback and state, and exchange the one-use handoff with its matching PKCE verifier. Clear sensitive parameters before rendering resources that could receive them. Serialize refresh and replace both returned tokens atomically. After an ambiguous handoff or refresh, reauthenticate instead of blindly replaying it.

## Verify tokens at the trust boundary

Use the Project's JWKS and a vetted JWT verifier. Pin EdDSA, match `kid`, verify signature, issuer, audience and time claims, and check `app_id` for the expected Application. The issuer is the Auth URL followed by `/projects/{project_public_id}`; the audience is the Project public ID. Key discovery uses `/projects/{project_public_id}/.well-known/jwks.json` on Auth.

Offline verification cannot see a newly revoked session or disabled user until the JWT expires. Use Project-key introspection when the request needs the current session decision. A valid token establishes identity; your application still decides whether that identity may perform the action.

## Operate the deployment

Use HTTPS, restrict Control ingress, separate PostgreSQL roles, and limit outbound traffic to intended provider, SMTP, and webhook destinations. Keep database backups and the compatible key material required to restore them. Exercise restore and verify that clients are using the intended deployment before resuming traffic.

OwlAuth is Beta. Report suspected vulnerabilities through [GitHub private vulnerability reporting](https://github.com/owlfoundry/owlauth/security/advisories/new), without real credentials or user data.
