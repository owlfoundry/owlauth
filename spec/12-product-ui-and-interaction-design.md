# 12. Product UI and interaction design

This chapter defines the product UX and interaction invariants for the embedded Hosted Auth UI (`/auth/`) and Control Console (`/console/`).

## Hosted Auth UI

- Display the Application and each currently available method from Runtime bootstrap. Show an inline email form when enabled and a distinct quick-continue option when session reuse is available. Serialize submissions across these methods. Keep OTP entry, email-link confirmation, and browser-session reuse explicit. For a provider pinned at login start, show a localized transition and submit the existing browser-protected selection action once. If the provider is unavailable or selection fails, show a restart path without substituting another provider or reusing a session. A mail scanner opening a magic link must not confirm proof or complete login.
- Present a clear restart path for expired, cancelled, or superseded interactions. Avoid revealing whether a submitted address already exists. Navigate only to destinations authorized by Runtime.
- Explain Application logout separately from browser logout. Use the logout preparation and explicit browser confirmation. For account changes, show proof requirements for each slot without presenting browser readiness as a committed mutation.
- Support keyboard operation and understandable inline errors. Keep proof URLs, codes, secrets, and user data out of telemetry, history where controllable, and third-party resources.

Use a neutral, light/dark-aware Hosted surface with the Project accent and grid/plain preference. The attribution switch hides only the OwlAuth badge; keep the Application or Project name and language switcher visible. Use document direction, logical spacing, and directional icons for RTL, and isolate LTR codes and addresses.

## Control Console

- On load, check the server-issued browser session. Explicit locking clears the cookie and cached private data; a failed clear must not be reported as success. Refreshing alone does not require re-entry of the operator bearer.

- Identify the deployment and selected Project before actions. Show pending, active, disabled, revoked, or deleted/staged states from the applicable contract; do not infer authority from client state.
- Require explicit user intent for destructive operations and preserve revision fences. On conflict, load current state and let the operator review again instead of retrying blindly.
- Treat once-returned credentials and hosted proof URLs as explicit handoff steps. Never offer to retrieve previously revealed material. Separate read-only metadata from privileged configuration changes.

- Project Settings exposes the presentation choices with accent swatches and a live preview. A save compares the revision shown on the form; on conflict, load current settings and let the operator review before saving again.

[Chapter 09](09-hosted-web-surfaces-and-control-auth.md) owns surface and credential boundaries.
