# OwlAuth Runtime SDK for Python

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

`get_config()` fetches public provider and email login configuration; `get_jwks()` fetches signing keys. Use `validate_callback()` and `exchange_handoff()` if the application handles those steps separately. Prefer the full callback URL; query-only input leaves origin/path checking to the application.

`refresh(refresh_token)` returns a new access/refresh pair. Replace both tokens together and serialize refresh requests in the application. `logout(access_token)` revokes the application session. To clear the hosted browser session, call `prepare_browser_logout(access_token, redirect_uri)` with a live access token and navigate to the returned `hosted_url`.

The SDK sends no cookies, follows no API redirects, caps responses at 1 MiB, and does not persist credentials. Set `timeout` in seconds (default 10), inject a callable `transport` for tests, or pass `allow_insecure_http=True` for loopback development. `OwlAuthError` exposes `code`, `status`, `message`, `request_id`, and `retryable`; `retryable` does not mean a handoff or refresh is safe to resend. Sensitive dataclass fields are hidden from `repr()`. `dataclasses.asdict()` explicitly includes them; treat the result as secret data.
