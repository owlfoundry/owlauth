# 配置身份提供商

在 **控制台 → 项目 → 身份提供商** 中选择 Google、GitHub、飞书 / Lark 或自定义 OIDC。先确定提供商标识，再复制页面上的**回调 URI**，然后创建上游客户端。请原样登记。这个地址属于 OwlAuth 的 Auth 服务，不是 Control 服务地址，也不是业务应用的重定向 URI。保存前修改提供商标识会改变回调 URI。

## Google {#google}

1. 打开 [Google Auth Platform](https://console.cloud.google.com/auth/overview)，选择 Google Cloud 项目。配置 **Branding** 和 **Audience**（OAuth 同意页面）。若外部应用处于测试状态，将用于验证的账号加入测试用户列表。正式使用前，按目标受众完成发布设置。
2. 在 **Clients** 中创建 **Web 应用**类型的 OAuth 客户端。将 OwlAuth 回调 URI 粘贴到**已获授权的重定向 URI**；**已获授权的 JavaScript 来源**不是同一个设置。
3. 将**客户端 ID**和**客户端密钥**填入 OwlAuth 并保存。Google 预设固定签发方为 `https://accounts.google.com`，默认请求 `openid`、`email` 和 `profile`。

## GitHub {#github}

1. 在 [GitHub Developer settings → OAuth Apps](https://github.com/settings/developers) 中注册 **OAuth App**，不要创建 GitHub App。填写业务应用的名称和主页地址。
2. 将 OwlAuth 回调 URI 填入 **Authorization callback URL**。每个 GitHub OAuth App 只支持一个回调地址。不同部署需要不同地址时，请分别创建 OAuth App。
3. 生成客户端密钥，将 **Client ID** 和 **Client Secret** 填入 OwlAuth 并保存。GitHub 默认请求 `read:user` 和 `user:email`。

## 飞书 / Lark {#feishu-lark}

1. 在**身份提供商**中选择**飞书 / Lark**，然后选择应用所在平台：**飞书**（`open.feishu.cn`）或 **Lark**（`open.larksuite.com`）。在[飞书开放平台](https://open.feishu.cn/app)或 [Lark 开发者后台](https://open.larksuite.com/app)创建或选择应用。
2. 复制页面显示的回调 URI，在**安全设置 → 重定向 URL** 中原样添加。从**凭证与基础信息**复制 **App ID** 和 **App Secret**，填入 OwlAuth。基础登录无需填写**权限范围**；如需填写，只添加上游应用已开通的权限。
3. 若只允许一家公司登录，在**高级设置**中填写其租户标识。登录时，上游用户信息必须返回完全一致的租户标识。留空时，允许上游应用已授权的任意租户中的用户登录。
4. 在飞书或 Lark 后台发布或启用应用，并确认应用对目标用户可用。在 OwlAuth 中保存并关联应用，再实际登录一次。出站测试检查端点是否符合出站策略，并不验证应用凭据或回调登记。

OwlAuth 使用应用内的 `open_id` 识别用户，不将飞书或 Lark 的邮箱地址视为已验证邮箱。创建此提供商前，请升级 Control CLI，以便读取项目的提供商列表。在关联此提供商前，请升级 Runtime SDK：此功能发布前的 SDK 会拒绝应用提供商列表中的 `feishu` 类型。升级 Rust SDK 时，请在对 `ProviderKind` 的穷尽匹配中添加 `ProviderKind::Feishu`。

## 自定义 OIDC {#custom-oidc}

1. 注册使用授权码流程和 `S256` PKCE 的机密 Web 客户端，并原样登记回调 URI。OwlAuth 支持 `RS256/384/512`、`PS256/384/512`、`ES256/384` 和 `EdDSA`（Ed25519）签名的 ID token。
2. 填写发现文档中的签发方 URL、客户端 ID、客户端密钥和权限范围。包含 `openid`，按需添加 `profile` 或 `email`。Microsoft Entra ID 请使用包含具体租户 ID 的 v2 签发方，勿使用 `common` 或 `organizations`。
3. 若上游要求特定客户端认证方式，请在**高级设置**中选择上游登记的方式。**自动**模式优先使用上游声明的 `client_secret_post`，只声明支持 `client_secret_basic` 或未提供列表时使用 `client_secret_basic`。
4. 运行**测试发现端点和出站访问**，查看发现端点、签名算法和策略诊断。此测试不检查客户端凭据、已登记的回调地址或 PKCE 是否实际强制执行。如果上游未声明 PKCE，请先确认使用新授权码且缺少 verifier 或 verifier 错误时令牌交换失败，再启用**允许缺少声明；我已验证 S256**。上游已声明 PKCE 方法但不包含 `S256` 时仍不兼容。

如果缺少资料字段，且已请求对应权限范围并得到 Bearer 访问令牌，OwlAuth 可以读取 JSON UserInfo。JWT 格式的 UserInfo 暂不支持。身份仍以 ID token 为准；UserInfo 不可用不会阻止登录。

## 关联应用

保存后，在**关联应用**中选择哪些应用提供该登录方式。打开应用页面复制 SDK 配置，并登记业务应用自己的重定向 URI。从应用实际发起一次登录，确认上游登记正确。之后可以从提供商详情或应用的**认证**页修改同一关联。

OwlAuth 使用签发方和主体标识上游账号，不以邮箱识别账号。若上游提供已验证邮箱、且应用选择了该资料字段，OwlAuth 可以返回此邮箱；不会据此自动关联账号，也不会用它替代 OwlAuth 自身的邮箱验证。

## 出站白名单

若项目启用了出站来源白名单，请添加所用提供商需要的全部来源。公网地址验证仍然生效。

| 提供商 | 所需 HTTPS 来源 |
| --- | --- |
| Google | `https://accounts.google.com`、`https://oauth2.googleapis.com`、`https://www.googleapis.com`、`https://openidconnect.googleapis.com`（UserInfo） |
| GitHub | `https://github.com`、`https://api.github.com` |
| 飞书 | `https://accounts.feishu.cn`、`https://open.feishu.cn` |
| Lark | `https://accounts.larksuite.com`、`https://open.larksuite.com` |
| 自定义 OIDC | 签发方，以及发现文档中授权、令牌、JWKS 和可选 UserInfo 端点的来源 |

连接内部提供商时，请添加对应的私网 CIDR；如使用内部 CA，请通过 `OWLAUTH_EGRESS_CA_FILE` 指定 PEM CA 证书包。浏览器也须信任提供商的 HTTPS 证书。

另见[托管登录界面与控制台](web-surfaces.md)和 [Runtime SDK](sdks.md)。
