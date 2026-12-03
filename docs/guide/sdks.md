# Runtime SDKs

The official TypeScript, Python, and Rust clients implement the OwlAuth Project Runtime protocol. Each client is bound to an Auth origin, a Project public ID (`owl_prj_...`), an Application public ID (`owl_app_...`), and a publishable key (`owl_pk_...`).

Starting a login returns a `hosted_url` served by the [Hosted Auth UI](web-surfaces.md) (`/auth/`). Send the user's browser there; after authentication, OwlAuth redirects back to your registered callback URI with `handoff_code` and `state` so your callback handler can exchange them for session tokens.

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

## Session lifecycle

| Operation | TypeScript | Python and Rust |
| --- | --- | --- |
| Public Application configuration | `getConfig()` | `get_config()` |
| Project JWKS | `getJwks()` | `get_jwks()` |
| Separate callback validation and exchange | `validateCallback()`, `exchangeHandoff()` | `validate_callback()`, `exchange_handoff()` |
| Rotate session tokens | `refresh(refreshToken)` | `refresh(refresh_token)` |
| Revoke the Application session | `logout(accessToken)` | `logout(access_token)` |
| Prepare hosted browser logout | `prepareBrowserLogout(accessToken, redirectUri)` | `prepare_browser_logout(access_token, redirect_uri)` |

Pass the full callback URL to `completeLogin` / `validateCallback` so origin, path, and `state` are all verified together. For browser logout, keep the Application session active, call `prepareBrowserLogout` with a live access token, and navigate the browser to the returned `hosted_url` to confirm ending the shared Project browser session. Confirming browser logout also revokes the associated Application session, so clear local session state after redirect return instead of calling `logout` again.

Each client defaults to a 10-second timeout, a 1 MiB response cap, zero automatic retries, no cookie jar, and redirect refusal on API requests. After an ambiguous network error during handoff exchange or refresh, reauthenticate cleanly instead of replaying a possibly consumed token. See [Security](security.md) for backend JWT verification.
