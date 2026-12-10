# Hosted Auth UI & Control Console

`owlauth-server` serves two embedded browser applications on separate listeners under a strict `script-src 'self'; style-src 'self'` CSP. Both support English, Simplified and Traditional Chinese, Japanese, Korean, Spanish, Brazilian Portuguese, French, German, and Arabic (right to left).

| Surface | Listener and path | Audience | Session custody |
| --- | --- | --- | --- |
| Hosted Auth UI | Auth (`/auth/`) | End users signing in, confirming email, logging out, or proving identity | Transaction-scoped `HttpOnly` Runtime cookies and CSRF |
| Control Console | Control (`/console/`) | Deployment operators | Signed 24-hour `HttpOnly` Control session cookie |

## Control Console (`/console/`)

Open `/console/` on the Control listener (`http://localhost:8081/console/` in local quickstart) and unlock with `OWLAUTH_CONTROL_API_KEY`.

![OwlAuth Control Console Project workspace](/images/control-console.png)

- **Deployment administration:** Create and switch Projects, manage Deployment SMTP fallback, and inspect System Status capabilities.
- **Project & Application setup:** Configure Application origins, redirect URIs and user profile fields. Use **Quick integration** to copy the Auth URL, public IDs, and publishable key for your SDK. [Set up Google, GitHub, or Custom OIDC](providers.md) using the callback preview, then connect the provider to Applications.
- **Hosted presentation:** In Project Settings, choose an accent, system/light/dark color scheme, grid or plain surface, default language, and whether to show the OwlAuth badge. These changes leave existing sign-ins and browser sessions valid.
- **Keys, users & webhooks:** Rotate or revoke Ed25519 signing keys, mint and revoke Project server keys, inspect user identities and active sessions, create and confirm two-stage identity mutations (`link`, `unlink`, `merge`), and manage signed webhook endpoints, test deliveries, and replays.
- **Language:** The Console uses a supported `?lang` hint first, then your saved preference, browser languages, or English. It removes only `lang` from the URL and remembers the selection in the non-secret `owlauth.console.locale` browser preference. Changing language does not add a query parameter.
- **Console session:** The operator key is sent only when unlocking and is not saved by the web app. A signed `HttpOnly; SameSite=Strict` cookie remains valid across reloads and tabs for 24 hours, or until the operator key is rotated. **Lock console** clears the cookie and local query cache; use it on a shared workstation. One-time credentials still require explicit acknowledgement.

## Hosted Auth UI (`/auth/`)

Open a Hosted Auth UI transaction at its `hosted_url`. Applications receive this URL when they start login or prepare browser logout through a [Runtime SDK](sdks.md). Operators receive it when they create an identity mutation intent in Control. The `/auth/` landing page shows an idle status screen.

![OwlAuth Hosted Auth UI showing Email, GitHub, and OIDC sign-in methods](/images/hosted-auth.png)

- **Sign-in (`/auth/interactions/{id}`):** The named Application displays its enabled providers and an inline email form when email is enabled. An existing browser session can be explicitly reused from the quick-continue card.
- **Email magic links (`/auth/email/confirm/{challenge}`):** A `GET` displays the confirmation screen. The user clicks the confirmation button to consume the proof, keeping automated link scans from completing sign-in.
- **Browser logout (`/auth/browser-logout/{preparation}`):** Confirmation ends the shared Project browser session and revokes the associated Application session. Application logout alone leaves the shared Project browser session active.
- **Identity proof (`/auth/identity-mutations/{intent}`):** Guides users through proving each required slot (`link`, `unlink`, `merge`) before Control applies the final mutation.
- **Branded recovery:** Expired, replayed, cancelled, or unavailable browser navigations render a safe recovery screen under the same origin and strict CSP.

Hosted Auth uses the first supported locale from the URL’s `?lang`, the SDK’s locale hint, browser preferences, the Project default, then English. Its switcher updates `lang` without dropping other parameters. Hosted Auth does not use browser storage. Verification email uses the language shown when it was requested. If a gateway removes `?lang` from a magic link, the page can still use the language stored with the challenge.

Hosted Auth marks the last successful sign-in method if it’s still available to the Application. The server keeps this hint for 90 days in a Project-scoped `HttpOnly` cookie, including after browser logout. It contains only a provider key or an email proof mode, never an email address or account identifier.

An Application can also [choose a specific provider at login start](sdks.md#hosted-language-and-direct-provider-entry). OwlAuth checks that it is assigned and available, then continues through the Hosted Auth page. If the provider is no longer available, the user must start again from the Application.
