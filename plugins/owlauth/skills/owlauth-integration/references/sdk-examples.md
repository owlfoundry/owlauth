# Runtime SDK examples

Use your OwlAuth Project and Application values and the Application's registered callback URL. After **Start login**, store the pending record securely for that browser and redirect to `pending.hosted_url`. For **Handle callback**, pass the full incoming URL and consume the pending record for that browser once. Store the returned tokens in the Application's session before calling other APIs.

## TypeScript

Install `@owlauth/client` with `pnpm add @owlauth/client`. Use ESM in a secure browser context or on Node.js 20+.

### Start login

```typescript
import { Client, type PendingLogin } from "@owlauth/client";

const client = new Client({
  baseUrl: "https://auth.example.com",
  projectPublicId: "owl_prj_example",
  applicationId: "owl_app_example",
  publishableKey: "owl_pk_example",
});

export async function startLogin(): Promise<PendingLogin> {
  return client.startLogin("https://app.example.com/auth/callback");
}
```

### Handle callback

```typescript
export async function handleCallback(callbackUrl: string, pending: PendingLogin) {
  return client.completeLogin(callbackUrl, pending);
}
```

For loopback development with an HTTP Auth base, set `allowInsecureHttp: true`.

## Python

Install `owlauth-client` with `pip install owlauth-client`.

### Start login

```python
from owlauth import Client, PendingLogin, SessionTokens

client = Client(
    "https://auth.example.com",
    "owl_prj_example",
    "owl_app_example",
    "owl_pk_example",
)


def start_login() -> PendingLogin:
    return client.start_login("https://app.example.com/auth/callback")
```

### Handle callback

```python
def handle_callback(callback_url: str, pending: PendingLogin) -> SessionTokens:
    return client.complete_login(callback_url, pending)
```

For loopback development with an HTTP Auth base, set `allow_insecure_http=True`.

## Rust

Install `owlauth-client` with `cargo add owlauth-client`. Run the handlers on a Tokio runtime.

### Start login

```rust
use owlauth_client::{Client, ClientConfig, OwlAuthError, PendingLogin, SessionTokens};

fn new_client() -> Result<Client, OwlAuthError> {
    Client::new(ClientConfig::new(
        "https://auth.example.com",
        "owl_prj_example",
        "owl_app_example",
        "owl_pk_example",
    ))
}

async fn start_login(client: &Client) -> Result<PendingLogin, OwlAuthError> {
    client.start_login("https://app.example.com/auth/callback").await
}
```

### Handle callback

```rust
async fn handle_callback(
    client: &Client,
    callback_url: &str,
    pending: PendingLogin,
) -> Result<SessionTokens, OwlAuthError> {
    client.complete_login(callback_url, &pending).await
}
```

For loopback development with an HTTP Auth base, set `config.allow_insecure_http = true` before constructing the client.

## Sessions

Serialize refresh requests and replace both tokens together. For hosted browser logout, prepare with an active access token and a registered redirect URI. Send the same browser to the returned `hosted_url` and let the user confirm. Keep the Application session active through confirmation; confirmed browser logout invalidates its linked sessions. Clear your local session on return.

See the [Runtime SDK guide](https://owlauth-docs.owlfoundry.org/guide/sdks).
