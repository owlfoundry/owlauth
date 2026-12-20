# Runtime SDKs

The official TypeScript, Python, and Rust clients implement the OwlAuth Project Runtime protocol. Each client is bound to an Auth origin, a Project public ID (`owl_prj_...`), an Application public ID (`owl_app_...`), and a publishable key (`owl_pk_...`).

Start a login and redirect the user's browser to the returned `hosted_url` on the [Hosted Auth UI](web-surfaces.md) (`/auth/`). After sign-in, OwlAuth redirects to your registered callback URI with `handoff_code` and `state`. The SDK validates the callback and exchanges the handoff code for session tokens.

## TypeScript

`@owlauth/client` is an ESM-only client for browsers and Node.js 20+ using Web Fetch and Web Crypto with zero runtime dependencies.

```sh
pnpm add @owlauth/client
```

```typescript
import { Client } from "@owlauth/client";

const client = new Client({
  baseUrl: "https://auth.example.com",
  projectPublicId: "owl_prj_example",
  applicationId: "owl_app_example",
  publishableKey: "owl_pk_example",
  // For local loopback HTTP only (e.g. http://localhost:8080):
  // allowInsecureHttp: true,
});

// Step 1: start login and store `pending` in your session before redirecting
export async function beginLogin(savePending: (p: unknown) => Promise<void>) {
  const pending = await client.startLogin("https://app.example.com/auth/callback");
  await savePending(pending);
  return pending.hosted_url;
}

// Step 2: on callback, load and consume `pending` once, then exchange the handoff
export async function finishLogin(
  callbackUrl: string,
  consumePending: () => Promise<Awaited<ReturnType<Client["startLogin"]>>>,
) {
  const pending = await consumePending();
  const tokens = await client.completeLogin(callbackUrl, pending);
  const user = await client.currentUser(tokens.access_token);
  return { tokens, user };
}
```

## Python

`owlauth-client` supports Python 3.11+ using only the Python standard library at runtime.

```sh
pip install owlauth-client
```

```python
from owlauth import Client, PendingLogin

client = Client(
    "https://auth.example.com",
    "owl_prj_example",
    "owl_app_example",
    "owl_pk_example",
    # For local loopback HTTP only (e.g. http://localhost:8080):
    # allow_insecure_http=True,
)


# Step 1: start login and store `pending` in your session before redirecting
def begin_login(save_pending) -> str:
    pending = client.start_login("https://app.example.com/auth/callback")
    save_pending(pending)
    return pending.hosted_url


# Step 2: on callback, load and consume `pending` once, then exchange the handoff
def finish_login(callback_url: str, consume_pending):
    pending: PendingLogin = consume_pending()
    tokens = client.complete_login(callback_url, pending)
    user = client.current_user(tokens.access_token)
    return tokens, user
```

## Rust

`owlauth-client` is an async client built on Tokio and `reqwest` with no server-crate dependency.

```sh
cargo add owlauth-client
```

```rust
use owlauth_client::{Client, ClientConfig, PendingLogin};

fn build_client() -> Result<Client, owlauth_client::Error> {
    let config = ClientConfig::new(
        "https://auth.example.com",
        "owl_prj_example",
        "owl_app_example",
        "owl_pk_example",
    );
    // For local loopback HTTP only (e.g. http://localhost:8080):
    // let config = config.allow_insecure_http();
    Client::new(config)
}

async fn begin_login(client: &Client) -> Result<PendingLogin, owlauth_client::Error> {
    // Store the returned PendingLogin in your session and redirect the browser to pending.hosted_url.
    client.start_login("https://app.example.com/auth/callback").await
}

async fn finish_login(
    client: &Client,
    callback_url: &str,
    pending: &PendingLogin,
) -> Result<(), owlauth_client::Error> {
    let tokens = client.complete_login(callback_url, pending).await?;
    let _user = client.current_user(&tokens.access_token).await?;
    Ok(())
}
```

## Hosted language and direct provider entry

Pass the optional language hint when starting login or preparing browser logout. To offer a provider button in your own Application, get its key from public Application config and pass it at login start. Continue navigating to OwlAuth’s returned `hosted_url`. An unavailable provider fails the pinned login rather than silently offering another method.

| SDK | Login options | Browser logout option |
| --- | --- | --- |
| TypeScript | `startLogin(redirectUri, { ui_locale: "fr", provider_key: "github" })` | `prepareBrowserLogout(token, redirectUri, { ui_locale: "fr" })` |
| Python | `start_login(redirect_uri, ui_locale="fr", provider_key="github")` | `prepare_browser_logout(token, redirect_uri, ui_locale="fr")` |
| Rust | `start_login_with_options(redirect_uri, StartLoginOptions { ... })` | `prepare_browser_logout_with_options(token, redirect_uri, BrowserLogoutOptions { ... })` |

Omit options when connecting to a server that does not support them. Unset fields are not sent.

## Session lifecycle

| Operation | TypeScript | Python and Rust |
| --- | --- | --- |
| Public Application configuration | `getConfig()` | `get_config()` |
| Project JWKS | `getJwks()` | `get_jwks()` |
| Separate callback validation and exchange | `validateCallback()`, `exchangeHandoff()` | `validate_callback()`, `exchange_handoff()` |
| Rotate session tokens | `refresh(refreshToken)` | `refresh(refresh_token)` |
| Revoke the Application session | `logout(accessToken)` | `logout(access_token)` |
| Prepare hosted browser logout | `prepareBrowserLogout(accessToken, redirectUri)` | `prepare_browser_logout(access_token, redirect_uri)` |

Pass the full callback URL to `completeLogin` or `validateCallback` to verify its origin, path, and `state` together.

To end the shared Project browser session, call `prepareBrowserLogout` with a live access token while the Application session is active. Send the browser to the returned `hosted_url` to confirm logout. Confirmation ends the Project browser session and revokes the associated Application session. Clear local session state when the browser returns.

All three clients use a 10-second timeout and a 1 MiB response cap by default. API requests reject redirects; the clients maintain no cookie jar and make no automatic retries. Start a new sign-in if a network failure leaves the result of a handoff exchange, refresh, or renewal unknown: the server may have consumed the code or token. See [Security](security.md) for backend JWT verification.

### Renew an active application session

1. In the Control Console, open the Application’s **Sessions** tab and enable renewal. Set an idle window and keep the Project’s total lifetime or choose an Application-specific cap. A cap no longer than the idle window leaves no room to extend. Choose **No total lifetime limit** only if ongoing activity should keep a session valid indefinitely.
2. Use `completeLoginGrant` and `refreshGrant` in TypeScript (or `complete_login_grant` and `refresh_grant` in Python and Rust) to receive `tokens` and `idle_renewal_available`. Fixed sessions and older servers report false. A policy change takes effect on new sign-ins and ends earlier renewable sessions of that Application.
3. On genuine user activity, call `renew` with the current refresh token if the grant advertises support. Coalesce activity across tabs and replicas, and serialize renewal with ordinary refresh. Store the returned token pair and capability together. Ordinary refresh keeps the session deadline; a background timer must not call `renew` to keep idle users signed in.

For example, with a seven-day idle window and no earlier total deadline, a sign-in on day 0 followed by activity and renewal on day 3 remains active on day 8. Seven days without renewal ends the session. The shared Project browser session keeps its own end time. If it has already expired, call Application `logout` to end an active Application session; do not represent this as confirmed shared-browser logout.
