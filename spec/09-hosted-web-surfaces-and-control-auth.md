# 09. Hosted web surfaces and Control auth

This chapter defines the origin, credential, and transport boundaries for the embedded Hosted Auth UI (`/auth/`) and Control Console (`/console/`).

| Surface | Origin and protocol | Authority |
| --- | --- | --- |
| Hosted Auth UI | Auth origin; Runtime interaction, proof, logout, and identity mutation bootstraps and actions | Transaction-specific Runtime browser cookie and CSRF; no Control or Project server key |
| Control Console | Control origin; Control discovery and Control API | Deployment operator bearer or browser-only Control session cookie; no Application session authority |

Runtime browser bootstraps may return protocol data. Keep navigation tied to server-issued destinations and exact registered callback URIs. Treat proof URLs, handoffs, and session credentials as sensitive. Render a supported recovery path when a proof expires or its policy changes. Never turn a magic-link GET into automatic proof consumption.

The deployment-wide operator bearer remains the credential for CLI, API clients, and MCP. The Console submits it once to same-origin `POST /console/session`; it must not retain it in JavaScript state or browser storage or send it to Auth or an unrelated origin. The Control listener issues a stateless, signed 24-hour `HttpOnly; SameSite=Strict; Path=/` cookie (`__Host-owl_console; Secure` on HTTPS, `owl_console` on loopback HTTP). Its HMAC key is derived from the exact operator bearer, deployment ID, and Control origin. Replacing the bearer invalidates existing sessions built with the old key. Same-origin `DELETE /console/session` clears the browser cookie; it does not revoke an independently copied token.

Browser session endpoints require the exact Control `Origin`, `Sec-Fetch-Site: same-origin`, and `X-OwlAuth-Console: 1`. Cookie-authenticated `/v1/*` requests require that custom header, exact `Origin` on mutations, and same-origin fetch metadata whenever supplied. Cookies are not accepted by Auth or MCP. Handle one-time secret reveals explicitly and keep their values out of caches, telemetry, and browsing history. Runtime must not import Server API or Control contracts.

Use distinct browser surfaces, maintain same-origin boundaries, and apply product UI requirements in [chapter 12](12-product-ui-and-interaction-design.md).

## Hosted presentation and locale

Project presentation is a typed set of choices: accent (`teal`, `neutral`, `blue`, `indigo`, `emerald`, `amber`, `rose`), color scheme (`system`, `light`, `dark`), surface (`grid`, `plain`), optional OwlAuth attribution, and a default locale. Defaults are teal, system, grid, visible attribution, and English. Changes advance `presentation_revision` independently of `security_revision` and do not invalidate login interactions or browser sessions.

Both browser surfaces support `en`, `zh-CN`, `zh-TW`, `ja`, `ko`, `es`, `pt-BR`, `fr`, `de`, and `ar`. Arabic uses RTL.

- **Control Console:** Resolve the first supported locale from `?lang`, the saved preference, browser language preferences, then `en`. A supported URL hint is saved and only `lang` is removed from the URL. Switching language updates the preference and document without adding a query parameter. The dedicated Control locale module can read and write only the non-secret `owlauth.console.locale` key in `localStorage`; no credentials or session state are stored there. Restricted storage does not block language selection.
- **Hosted Runtime:** Resolve the first supported locale from `?lang`, the bootstrap `ui_locale` hint, browser language preferences, Project default, then `en`. The switcher updates only `lang` without navigation or reintroducing a consumed proof fragment. Runtime never reads or writes browser storage.

Runtime sets the typed theme, color scheme, and surface on the document before styles load. Pages without verified Project context use the safe defaults. Hosted assets, including the Arabic font, are same-origin and require no inline script, inline style allowance, or additional CSP origins.
