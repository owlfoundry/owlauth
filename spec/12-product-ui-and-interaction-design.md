# 12. Product UI and interaction design

The Hosted Auth UI and Control Console are being rebuilt against v1. These requirements constrain the rebuild; they do not promise frontend routes, assets, screenshots, or release dates.

## Hosted Auth UI

- Display the Application and each currently available method from Runtime bootstrap. Keep provider selection, OTP entry, email-link confirmation, and browser-session reuse explicit. A mail scanner opening a magic link must not confirm proof or complete login.
- Present a clear restart path for expired, cancelled, or superseded interactions. Avoid revealing whether a submitted address already exists. Navigate only to destinations authorized by Runtime.
- Explain Application logout separately from browser logout. Use the logout preparation and explicit browser confirmation. For account changes, show proof requirements for each slot without presenting browser readiness as a committed mutation.
- Support keyboard operation and understandable inline errors. Keep proof URLs, codes, secrets, and user data out of telemetry, history where controllable, and third-party resources.

## Control Console

- Identify the deployment and selected Project before actions. Show pending, active, disabled, revoked, or deleted/staged states from the applicable contract; do not infer authority from client state.
- Require explicit user intent for destructive operations and preserve revision fences. On conflict, load current state and let the operator review again instead of retrying blindly.
- Treat once-returned credentials and hosted proof URLs as explicit handoff steps. Never offer to retrieve previously revealed material. Separate read-only metadata from privileged configuration changes.

[Chapter 09](09-hosted-web-surfaces-and-control-auth.md) owns surface and credential boundaries.
