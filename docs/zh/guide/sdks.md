# Runtime SDK

OwlAuth 官方提供 TypeScript、Python 和 Rust 客户端，实现项目级 Runtime 协议。每个客户端都绑定到一个 Auth 源、一个项目公开 ID（`owl_prj_...`）、一个应用公开 ID（`owl_app_...`）和一把可公开密钥（`owl_pk_...`）。

发起登录后，将用户浏览器重定向到 `hosted_url` 指定的[托管登录界面](web-surfaces.md)（`/auth/`）。登录完成后，OwlAuth 将浏览器重定向到已注册的回调 URI，并附带 `handoff_code` 和 `state`。SDK 验证回调，再用交接码换取会话令牌。

## TypeScript

`@owlauth/client` 面向浏览器和 Node.js 20+，采用 ESM，使用 Web Fetch 和 Web Crypto，无运行时依赖。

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

`owlauth-client` 支持 Python 3.11+，运行时只依赖 Python 标准库。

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

`owlauth-client` 是基于 Tokio 和 `reqwest` 的异步客户端，无需依赖服务端 crate。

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

## 托管语言和指定提供商

发起登录或准备浏览器退出登录时，可传入语言提示。如果要在应用内直接展示提供商按钮，请从公开应用配置获取提供商的键，并在发起登录时传入。浏览器仍需访问 OwlAuth 返回的 `hosted_url`。如果指定的提供商不可用，登录会失败，不会自动切换到其他登录方式。

| SDK | 登录选项 | 浏览器退出登录选项 |
| --- | --- | --- |
| TypeScript | `startLogin(redirectUri, { ui_locale: "fr", provider_key: "github" })` | `prepareBrowserLogout(token, redirectUri, { ui_locale: "fr" })` |
| Python | `start_login(redirect_uri, ui_locale="fr", provider_key="github")` | `prepare_browser_logout(token, redirect_uri, ui_locale="fr")` |
| Rust | `start_login_with_options(redirect_uri, StartLoginOptions { ... })` | `prepare_browser_logout_with_options(token, redirect_uri, BrowserLogoutOptions { ... })` |

连接不支持这些选项的旧服务端时，请省略选项。SDK 不会发送未设置的字段。

## 会话生命周期

| 操作 | TypeScript | Python 和 Rust |
| --- | --- | --- |
| 读取应用公开配置 | `getConfig()` | `get_config()` |
| 读取项目 JWKS | `getJwks()` | `get_jwks()` |
| 分步验证回调和交换交接码 | `validateCallback()`、`exchangeHandoff()` | `validate_callback()`、`exchange_handoff()` |
| 轮换会话令牌 | `refresh(refreshToken)` | `refresh(refresh_token)` |
| 撤销应用会话 | `logout(accessToken)` | `logout(access_token)` |
| 准备通过托管界面退出浏览器会话 | `prepareBrowserLogout(accessToken, redirectUri)` | `prepare_browser_logout(access_token, redirect_uri)` |

将完整回调 URL 传给 `completeLogin` 或 `validateCallback`，以便同时验证来源、路径和 `state`。

要结束共享的项目浏览器会话，请在应用会话仍有效时使用有效的访问令牌调用 `prepareBrowserLogout`。将浏览器重定向到返回的 `hosted_url`，由用户确认退出。确认后，项目浏览器会话结束，关联的应用会话也被撤销。浏览器跳转回应用时清除本地会话状态。

三个客户端默认使用 10 秒超时和 1 MiB 响应体大小上限。API 请求拒绝重定向，不保存 Cookie，也不自动重试。若网络故障导致交接码交换、刷新或续期结果不明，请重新发起登录：服务端可能已经消耗了原来的交接码或令牌。后端 JWT 验证见[安全](security.md)。

### 为活跃的应用会话续期

1. 在控制台打开应用的**会话**页签并启用续期。设置空闲时限，再使用项目总有效期或为应用指定上限。总有效期不长于空闲时限时，会话无法续期。只有在明确希望会话随持续活动一直有效时，才选择**不设总有效期上限**。
2. 在 TypeScript 中使用 `completeLoginGrant` 和 `refreshGrant`，在 Python 和 Rust 中使用 `complete_login_grant` 和 `refresh_grant`，以同时获得 `tokens` 和 `idle_renewal_available`。固定期限会话和旧服务端返回的能力值为 false。修改策略后，新登录会应用新策略，此应用之前的可续期会话会结束。
3. 发现真实用户活动且当前会话支持续期时，将当前刷新令牌传给 `renew`。合并多个标签页和应用副本上的活动信号，串行执行续期和常规刷新，并一起保存返回的令牌对与能力值。常规刷新不会改变会话到期时间；不要用后台定时任务为闲置用户调用 `renew`。

例如，空闲时限为七天且没有更早的总期限时，第 0 天登录、第 3 天活动并续期，第 8 天仍然有效。连续七天未续期，会话结束。共享的项目浏览器会话有自己的到期时间。若它已到期，可以用应用的 `logout` 结束仍有效的应用会话，但不能将此当作已确认的共享浏览器退出。
