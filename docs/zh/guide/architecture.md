# 架构

OwlAuth 通过两个监听器提供三类 HTTP API 和两个内置 Web 应用，使用 PostgreSQL 17 存储数据。可以在一个进程中运行两个监听器（`OWLAUTH_MODE=all`），也可以在独立进程中运行 Auth 和 Control，共用同一个数据库。

| 接口 | 监听器 | 凭据 | 职责 |
| --- | --- | --- | --- |
| Runtime API 与托管登录界面（`/auth/`） | Auth | 发起登录时使用应用可公开密钥，后续使用事务 Cookie、CSRF 凭据或会话令牌 | 登录、邮箱证明、浏览器退出登录、身份证明、会话、当前用户、项目 JWKS |
| Server API | Auth | 项目服务端密钥 | 后端读取用户身份、按邮箱查找用户、实时检查访问令牌 |
| Control API 与控制台（`/console/`） | Control | 部署运维密钥 | 管理项目、应用、身份提供方、用户、密钥、SMTP 和 Webhook |

```mermaid
flowchart LR
    Browser["用户浏览器 / 应用"] --> Auth["Auth 监听器"]
    Backend["应用后端"] --> Auth
    Operator["运维人员 / CLI / MCP"] --> Control["Control 监听器"]
    Auth --> Runtime["Runtime API + 托管登录界面 (/auth/)"]
    Auth --> Server["Server API"]
    Control --> Admin["Control API + 控制台 (/console/)"]
    Runtime --> PG[(PostgreSQL 17)]
    Server --> PG
    Admin --> PG
    Runtime --> Providers["上游 OIDC / GitHub / SMTP"]
```

Auth 监听器将请求分发给 Runtime 和 Server API。两者各自使用独立的路由、凭据、响应策略和 PostgreSQL 连接池。Auth 的 `/ready` 检查这两个连接池，Control 的 `/ready` 检查自己的连接池。将 Control 部署在运维专用网络中。

## 项目与应用模型

**项目（Project）**是用户目录、Ed25519 签名密钥、身份提供方和会话的隔离边界。项目内的**应用（Application）**共享用户目录。各应用独立配置允许的来源、重定向 URI、登录方式、用户投影字段和 Webhook 端点。

- Control API 和 Server API 路径使用内部资源 UUID（`project_id`、`application_id`）。
- Runtime API、SDK 和 JWT 使用公开 ID（`owl_prj_...`、`owl_app_...`）；JWT 的 `aud` 和 `app_id` 声明使用这些 ID。发起登录时使用可公开密钥（`owl_pk_...`）。
- OwlAuth 作为 OAuth/OIDC 客户端连接上游身份提供方。下游应用通过 OwlAuth 的 PKCE 交接协议集成。
- 应用负责产品授权，包括成员关系、角色、计费和资源访问。

## OpenAPI 契约与内置 Web 资源

通过已安装的服务端二进制文件直接导出三份 OpenAPI 3.1 契约：

```sh
owlauth-server --openapi runtime > runtime.json
owlauth-server --openapi server > server.json
owlauth-server --openapi control > control.json
```

在源码仓库中执行 `make openapi`，可将三份契约导出到 `target/openapi/`。

[托管登录界面与控制台](web-surfaces.md)分别依据 Runtime 和 Control 的 OpenAPI 契约独立编译。资源生成指纹，在构建和启动时进行 SHA-256 校验，并嵌入 `owlauth-server`。[Runtime SDK](sdks.md) 实现应用接入协议；应用后端依据 `server.json` 直接调用 Server API；运维人员通过 `/console/`、[CLI 或远程 MCP](agent-integrations.md) 管理部署。
