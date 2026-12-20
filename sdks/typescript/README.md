# OwlAuth Runtime SDK for TypeScript

`@owlauth/client` is the Beta, ESM-only client for OwlAuth Project Auth. Use it in a secure browser context or on Node.js 20+. It uses Web Fetch and Web Crypto with no runtime dependencies.

```sh
pnpm add @owlauth/client
```

## Start login

Replace the example IDs and key with your Project and Application values. Use your Application's registered callback URL.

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

Store the returned pending record securely for that browser before redirecting it to `pending.hosted_url`.

## Handle callback

Pass the full incoming callback URL and the pending record held for that browser. Consume that record once, validate the callback, and exchange the handoff. Store the returned tokens in your application session before using `currentUser(accessToken)`.

```typescript
export async function handleCallback(callbackUrl: string, pending: PendingLogin) {
  return client.completeLogin(callbackUrl, pending);
}
```

`completeLogin()` validates and exchanges in one call. Use the exported `validateCallback()` helper and `client.exchangeHandoff()` to handle those steps separately. If you pass only a query string, your application must verify the callback origin and path.

## Sessions and transport

Use `getConfig()` for public sign-in configuration and `getJwks()` for signing keys. Serialize refresh requests and replace both tokens returned by `refresh(refreshToken)` together.

For Applications that opt in to idle renewal, use `completeLoginGrant()`, `exchangeHandoffGrant()`, or `refreshGrant()` to read `idle_renewal_available` alongside `tokens`. On user activity, call `renew(refreshToken)` only when available. Serialize both rotations and save the new pair and capability together. `refresh()` keeps the original deadline.

`logout(accessToken)` revokes the Application session. For hosted browser logout, use `prepareBrowserLogout(accessToken, redirectUri)` with a registered redirect URI while the Application session is active. Send the same browser to `hosted_url` and let the user confirm. Keep the Application session active through confirmation; confirmed browser logout invalidates its linked sessions. Clear your local session on return.

Requests default to 10 seconds (`timeoutMs`) and a 1 MiB response limit. The SDK follows no redirects and sends no cookies. Set `allowInsecureHttp: true` with a loopback base such as `http://127.0.0.1:8080` for local development. Pass `fetch` to inject a transport.

`OwlAuthError` exposes `code`, `status`, `message`, `requestId`, and `retryable`. Check the outcome before retrying an ambiguous handoff or refresh. Ordinary inspection redacts credentials; `JSON.stringify()` includes them, so protect the serialized data.

See the [Runtime SDK guide](https://owlauth-docs.owlfoundry.org/guide/sdks).
