# OwlAuth Runtime SDK for TypeScript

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

Use `getConfig()` for public provider and email login configuration and `getJwks()` for signing keys. `validateCallback()` and `exchangeHandoff()` are available if the application handles those steps separately. Prefer the full callback URL; query-only input leaves origin/path checking to the application.

`refresh(refreshToken)` returns a new access/refresh pair. Replace both tokens together and serialize refresh requests in the application. `logout(accessToken)` revokes the application session. To clear the hosted browser session, call `prepareBrowserLogout(accessToken, redirectUri)` with a live access token and navigate to the returned `hosted_url`.

The SDK sends no cookies, does not follow API redirects, caps responses at 1 MiB, and does not persist credentials. Set `timeoutMs` to override the 10-second timeout, `fetch` to inject a transport, or `allowInsecureHttp: true` for loopback development. An `OwlAuthError` exposes `code`, `status`, `message`, `requestId`, and `retryable`; `retryable` does not mean a handoff or refresh is safe to resend. Pending login and session token objects omit credentials from ordinary inspection; `JSON.stringify()` intentionally includes them, so handle the resulting JSON as a secret.
