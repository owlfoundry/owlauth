# Hosted Auth UI & Control Console

`owlauth-server` embeds two isolated browser applications compiled directly into the binary and served under a strict `script-src 'self'; style-src 'self'` CSP.

| Surface | Listener and path | Audience | Session custody |
| --- | --- | --- | --- |
| Hosted Auth UI | Auth (`/auth/`) | End users signing in, confirming email, logging out, or proving identity | Transaction-scoped `HttpOnly` Runtime cookies and CSRF |
| Control Console | Control (`/console/`) | Deployment operators | Operator API key held in page memory only |

## Control Console (`/console/`)

Open `/console/` on the Control listener (`http://localhost:8081/console/` in local quickstart) and unlock with `OWLAUTH_CONTROL_API_KEY`.

![OwlAuth Control Console managing Project Applications and sign-in methods](/images/control-console.png)

- **Deployment administration:** Create and switch Projects, manage Deployment SMTP fallback, and inspect System Status capabilities.
- **Project & Application setup:** Configure Application allowed origins, redirect URIs, user projection fields, assigned upstream providers (GitHub / OIDC with issuer preflight), passwordless email policy, and Project SMTP.
- **Keys, users & webhooks:** Rotate or revoke Ed25519 signing keys, mint and revoke Project server keys, inspect user identities and active sessions, create and confirm two-stage identity mutations (`link`, `unlink`, `merge`), and manage signed webhook endpoints, test deliveries, and replays.
- **In-memory credential handling:** The operator key lives strictly in JavaScript closure memory. Locking the console, receiving `401`, reloading, or leaving the page (`pagehide`/bfcache) immediately clears the credential and all cached query state. One-time server keys and webhook secrets require explicit acknowledgement before closing the reveal dialog.

## Hosted Auth UI (`/auth/`)

The Hosted Auth UI is transaction-driven: your Application initiates a login or browser logout through a [Runtime SDK](sdks.md) (or an operator creates an identity mutation intent in Control) and sends the browser to the returned `hosted_url`. Visiting bare `/auth/` directly renders an idle status screen.

![OwlAuth Hosted Auth UI showing Email, GitHub, and OIDC sign-in methods](/images/hosted-auth.png)

- **Sign-in (`/auth/interactions/{id}`):** Displays the Application's enabled providers and passwordless email options (verification code or sign-in link), plus explicit existing-browser-session reuse when available.
- **Email magic links (`/auth/email/confirm/{challenge}`):** Requires an explicit button click before consuming proof so automated link scanners never complete login on `GET`.
- **Browser logout (`/auth/browser-logout/{preparation}`):** Confirms ending the shared Project browser session separately from Application session revocation.
- **Identity proof (`/auth/identity-mutations/{intent}`):** Guides users through proving each required slot (`link`, `unlink`, `merge`) before Control applies the final mutation.
- **Branded recovery:** Expired, replayed, cancelled, or unavailable browser navigations render a safe recovery screen under the same origin and strict CSP.
