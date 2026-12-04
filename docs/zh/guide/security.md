# 安全

## 凭据边界

- **可公开密钥（`owl_pk_...`）：** 发起 Runtime 登录时用来标识应用。将 PKCE 验证器、交接码、会话令牌和托管证明 URL 作为敏感信息保护。
- **项目服务端密钥（`owl_sk_v1_...`）：** 授权应用后端在一个项目内调用 Server API 读取数据和实时检查令牌。密钥仅在创建时返回一次，应立即保存到后端的密钥管理系统。轮换或泄露时撤销旧密钥。
- **Control 运维密钥（`owl_ctrl_v1_...`）：** 通过 HTTP、CLI、控制台和可选的远程 MCP 授予部署级 Control 权限。凭据不得进入面向终端用户的浏览器应用、源码仓库、日志或不可信的提示词。运维人员在 Control 源上的官方[控制台](web-surfaces.md)提交密钥以换取有效期为 24 小时的签名 `HttpOnly` 浏览器会话。控制台不会保存密钥；锁定会清除 Cookie，轮换密钥会使旧会话失效。

## 应用登录流程

- 准确登记应用允许的来源和重定向 URI。
- 将每笔待完成的登录事务（`state` 和 PKCE 验证器）绑定到发起登录的浏览器会话。验证完整回调 URL，并在交换 `handoff_code` 时一次性消费待完成记录。
- 渲染页面前移除回调查询参数，防止参数通过来源请求头泄露。
- 串行刷新令牌，原子替换访问令牌和刷新令牌。交接或刷新结果不明时，重新发起登录。

## 在信任边界验证访问令牌

使用经过审查的库，根据 Auth 上的 `/projects/{project_public_id}/.well-known/jwks.json` 验证 JWT：

- 固定算法为 `EdDSA`，按 `kid` 匹配密钥。
- 验证签名、`exp`/`nbf`、`iss`（`{OWLAUTH_AUTH_URL}/projects/{project_public_id}`）和 `aud`（`project_public_id`）。
- 路由限定到特定应用时，检查 `app_id`。

使用 JWKS 离线验证令牌时，可检查包括 `exp` 在内的令牌声明，无需查询当前会话或用户状态。若端点需要及时识别会话撤销或用户停用，使用项目服务端密钥调用 `POST /v1/projects/{project_id}/tokens/introspect`。

## 部署安全

- 在 Auth 前终止 HTTPS，通过运维 VPN 或私有入口隔离 Control。
- 为 PostgreSQL 配置独立的服务角色并使用 `OWLAUTH_MIGRATION_MODE=verify`。通过项目出站策略限制身份提供方、SMTP 和 Webhook 的目标地址。
- 将 PostgreSQL 数据、匹配的 `OWLAUTH_DEPLOYMENT_ID` 和根密钥环一同备份，定期验证恢复流程。

发现疑似漏洞时，请通过 [GitHub 私密漏洞报告](https://github.com/owlfoundry/owlauth/security/advisories/new) 提交。
