# OwlAuth Runtime SDK for Python

`owlauth-client` is the Beta client for OwlAuth Project Auth. It supports Python 3.11+ and uses the standard library at runtime.

```sh
pip install owlauth-client
```

## Start login

Replace the example IDs and key with your Project and Application values. Use your Application's registered callback URL.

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

Store the returned pending record securely for that browser before redirecting it to `pending.hosted_url`.

## Handle callback

Pass the full incoming callback URL and the pending record held for that browser. Consume that record once, validate the callback, and exchange the handoff. Store the returned tokens in your application session before using `current_user(access_token)`.

```python
def handle_callback(callback_url: str, pending: PendingLogin) -> SessionTokens:
    return client.complete_login(callback_url, pending)
```

`complete_login()` validates and exchanges in one call. Use the exported `validate_callback()` helper and `client.exchange_handoff()` to handle those steps separately. If you pass only a query string, your application must verify the callback origin and path.

## Sessions and transport

Use `get_config()` for public sign-in configuration and `get_jwks()` for signing keys. Serialize refresh requests and replace both tokens returned by `refresh(refresh_token)` together.

For Applications that opt in to idle renewal, use `complete_login_grant()`, `exchange_handoff_grant()`, or `refresh_grant()` to read `idle_renewal_available` alongside `tokens`. On user activity, call `renew(refresh_token)` only when available. Serialize both rotations and save the new pair and capability together. `refresh()` keeps the original deadline.

`logout(access_token)` revokes the Application session. For hosted browser logout, use `prepare_browser_logout(access_token, redirect_uri)` with a registered redirect URI while the Application session is active. Send the same browser to `hosted_url` and let the user confirm. Keep the Application session active through confirmation; confirmed browser logout invalidates its linked sessions. Clear your local session on return.

Requests default to 10 seconds (`timeout`) and a 1 MiB response limit. The SDK follows no redirects and sends no cookies. Set `allow_insecure_http=True` with a loopback base such as `http://127.0.0.1:8080` for local development. An injected `transport` must enforce the request deadline and response limit without redirects or cookies.

`OwlAuthError` exposes `code`, `status`, `message`, `request_id`, and `retryable`. Check the outcome before retrying an ambiguous handoff or refresh. `repr()` hides sensitive dataclass fields; `dataclasses.asdict()` includes them, so protect the serialized data.

See the [Runtime SDK guide](https://owlauth-docs.owlfoundry.org/guide/sdks).
