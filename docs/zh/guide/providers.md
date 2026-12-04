# 配置身份提供商

在 **控制台 → 项目 → 身份提供商** 中选择 Google、GitHub 或自定义 OIDC。先确定提供商标识，再复制页面上的**回调 URI**，然后创建上游客户端。请原样登记。这个地址属于 OwlAuth 的 Auth 服务，不是 Control 服务地址，也不是业务应用的重定向 URI。保存前修改提供商标识会改变回调 URI。

## Google {#google}

1. 打开 [Google Auth Platform](https://console.cloud.google.com/auth/overview)，选择 Google Cloud 项目。配置 **Branding** 和 **Audience**（OAuth 同意页面）。若外部应用处于测试状态，将用于验证的账号加入测试用户列表。正式使用前，按目标受众完成发布设置。
2. 在 **Clients** 中创建 **Web 应用**类型的 OAuth 客户端。将 OwlAuth 回调 URI 粘贴到**已获授权的重定向 URI**；**已获授权的 JavaScript 来源**不是同一个设置。
3. 将**客户端 ID**和**客户端密钥**填入 OwlAuth 并保存。Google 预设固定签发方为 `https://accounts.google.com`，默认请求 `openid`、`email` 和 `profile`。

## GitHub {#github}

1. 在 [GitHub Developer settings → OAuth Apps](https://github.com/settings/developers) 中注册 **OAuth App**，不要创建 GitHub App。填写业务应用的名称和主页地址。
2. 将 OwlAuth 回调 URI 填入 **Authorization callback URL**。每个 GitHub OAuth App 只支持一个回调地址。不同部署需要不同地址时，请分别创建 OAuth App。
3. 生成客户端密钥，将 **Client ID** 和 **Client Secret** 填入 OwlAuth 并保存。GitHub 默认请求 `read:user` 和 `user:email`。

## 自定义 OIDC {#custom-oidc}

1. 在 OpenID Connect 提供商处注册机密 Web 客户端。客户端须使用带 PKCE（`S256`）的授权码流程。上游须支持 RS256 ID token，并允许使用 `client_secret_post` 或 `client_secret_basic` 交换令牌。
2. 原样登记回调 URI。在 OwlAuth 中填写发现签发方（不是授权端点）、客户端 ID、客户端密钥和权限范围。权限范围包含 `openid`；按需添加提供商支持的 `email`、`profile`。
3. 保存前可以运行**测试发现端点和出站访问**。该测试检查元数据及网络策略，不验证客户端凭据、已登记的回调地址或完整登录流程。

## 关联应用

保存后，在**关联应用**中选择哪些应用提供该登录方式。打开应用页面复制 SDK 配置，并登记业务应用自己的重定向 URI。从应用实际发起一次登录，确认上游登记正确。之后可以从提供商详情或应用的**认证**页修改同一关联。

OwlAuth 使用签发方和主体标识上游账号，不以邮箱识别账号。若上游提供已验证邮箱、且应用选择了该资料字段，OwlAuth 可以返回此邮箱；不会据此自动关联账号，也不会用它替代 OwlAuth 自身的邮箱验证。

## 出站白名单

若项目启用了出站来源白名单，请添加所用提供商需要的全部来源。公网地址验证仍然生效。

| 提供商 | 所需 HTTPS 来源 |
| --- | --- |
| Google | `https://accounts.google.com`、`https://oauth2.googleapis.com`、`https://www.googleapis.com` |
| GitHub | `https://github.com`、`https://api.github.com` |
| 自定义 OIDC | 签发方，以及发现文档中授权、令牌、JWKS 端点的来源 |

另见[托管登录界面与控制台](web-surfaces.md)和 [Runtime SDK](sdks.md)。
