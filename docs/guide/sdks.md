# Runtime SDKs

The official TypeScript, Python, and Rust clients implement Project Runtime. Each client is bound to one Auth URL, Project public ID, Application public ID, and publishable key. Use separate HTTP clients for the backend-only Server API and Control.

Starting a login returns a `hosted_url` served by the embedded Hosted Auth UI (`/auth/`) on the Auth listener, where the user completes sign-in before returning to your registered callback URI.

## TypeScript

`@owlauth/client` is the Beta, pre-1.0 client for OwlAuth Project Auth. It uses Web Fetch and Web Crypto, with no runtime dependencies. Use a secure browser context or Node.js 20+.

```sh
pnpm add @owlauth/client
```

```typescript
import { Client } from "@owlauth/client";

const client = new Client({
  baseUrl: "https://auth.example.com",
  projectPublicId: "prj_example",
  applicationId: "app_example",
  publishableKey: "pk_example",
});

const pending = await client.startLogin("https://app.example.com/auth/callback");
// Keep pending transaction state protected on the application side.
// Send the browser to pending.hosted_url.

// On return, load the pending record for this browser, then consume it once.
const tokens = await client.completeLogin(callbackUrl, pending);
const user = await client.currentUser(tokens.access_token);
```

## Python

`owlauth-client` is the Beta, pre-1.0 client for OwlAuth Project Auth. It supports Python 3.11+ and uses only the standard library at runtime.

```sh
pip install owlauth-client
```

```python
from owlauth import Client

client = Client("https://auth.example.com", "prj_example", "app_example", "pk_example")
pending = client.start_login("https://app.example.com/auth/callback")
# Keep pending transaction state protected on the application side.
# Send the browser to pending.hosted_url.

# On return, load the pending record for this browser, then consume it once.
tokens = client.complete_login(callback_url, pending)
user = client.current_user(tokens.access_token)
```

## Rust

`owlauth-client` is the asynchronous Beta, pre-1.0 client for OwlAuth Project Auth. It uses Tokio and reqwest and can be built independently of the OwlAuth server.

```sh
cargo add owlauth-client
```

```rust
use owlauth_client::{Client, ClientConfig};

let client = Client::new(ClientConfig::new(
    "https://auth.example.com",
    "prj_example",
    "app_example",
    "pk_example",
))?;
let pending = client.start_login("https://app.example.com/auth/callback").await?;
// Keep pending transaction state protected on the application side.
// Send the browser to pending.hosted_url.

// On return, load the pending record for this browser, then consume it once.
let tokens = client.complete_login(callback_url, &pending).await?;
let user = client.current_user(&tokens.access_token).await?;
```

## Session lifecycle

| Operation | TypeScript | Python and Rust |
| --- | --- | --- |
| Public Application configuration | `getConfig()` | `get_config()` |
| Project JWKS | `getJwks()` | `get_jwks()` |
| Separate callback validation and exchange | `validateCallback()`, `exchangeHandoff()` | `validate_callback()`, `exchange_handoff()` |
| Rotate session tokens | `refresh(refreshToken)` | `refresh(refresh_token)` (borrow the string in Rust) |
| Revoke the Application session | `logout(accessToken)` | `logout(access_token)` (borrow in Rust) |
| Prepare hosted browser logout | `prepareBrowserLogout(accessToken, redirectUri)` | `prepare_browser_logout(access_token, redirect_uri)` (borrow in Rust) |

Use the full callback URL to bind origin and path; a query-only callback leaves that binding to your application. For browser logout, prepare with a live access token and navigate to the returned `hosted_url`. The SDK has no cookie jar, background refresh, token persistence, or JWT verifier.

The clients default to a 10-second timeout and a 1 MiB response cap. They refuse API redirects, send no cookies, and do not retry automatically. Use HTTPS except when explicitly enabling HTTP for loopback development. A retryable error describes the failure, not permission to replay a possibly consumed handoff or rotated refresh. See [Security](security.md) for application responsibilities.
