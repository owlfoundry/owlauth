# OwlAuth Runtime SDK for Rust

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

`get_config()` fetches public provider and email login configuration; `get_jwks()` fetches signing keys. Use `validate_callback()` and `exchange_handoff()` if the application handles those steps separately. Prefer the full callback URL; query-only input leaves origin/path checking to the application.

`refresh(&refresh_token)` returns a new access/refresh pair. Replace both tokens together and serialize refresh requests in the application. `logout(&access_token)` revokes the application session. To clear the hosted browser session, call `prepare_browser_logout(&access_token, redirect_uri)` with a live access token and navigate to the returned `hosted_url`.

The SDK sends no cookies, follows no API redirects, caps responses at 1 MiB, and does not persist credentials. Change `ClientConfig::timeout` to override the 10-second timeout, enable `allow_insecure_http` only for loopback development, or use `Client::with_transport` to inject a transport. `OwlAuthError` carries `code`, `status`, `message`, `request_id`, and `retryable`; `retryable` does not mean a handoff or refresh is safe to resend. Sensitive values are omitted from `Debug`, but explicit Serde serialization of pending state and session tokens includes them.
