# 使用 OwlAuth 构建 SaaS 应用

OwlAuth 验证用户身份，按项目保存用户资料和会话。应用负责产品访问权限与业务状态，包括候补名单、邀请资格、组织、成员关系、角色、计费和资源权限。

共享用户目录、信任同一套签名密钥的应用可放在同一个**项目**。需要隔离用户目录或令牌受众时，使用独立的**项目**。

## 1. 将用户关联到业务账户

1. 完成 [Runtime 登录](sdks.md)，用项目的 JWKS 验证访问令牌，详见[安全](security.md)。
2. 使用 `(project_public_id, sub)` 标识本地用户记录。路由仅面向特定应用时，校验 `app_id`。
3. Web 应用采用 **BFF（Backend for Frontend）**：在后端保存 `pkce_verifier`、`access_token` 和 `refresh_token`，向浏览器发放带 `HttpOnly; Secure; SameSite=Lax` 属性的应用会话 Cookie。原生、桌面或 CLI 客户端使用操作系统的安全凭据存储，串行刷新令牌，并原子替换两个令牌。
4. 每次访问产品功能时，由应用根据本地账户状态、成员关系和角色记录执行授权。

## 2. 邀请制访问、候补名单与团队邀请

用户首次通过 OIDC、GitHub 或无密码邮件登录并完成验证后，OwlAuth 会创建项目用户记录。对于邀请制产品，在应用中记录 `waitlisted`（候补）或 `active`（已激活）状态，由应用决定何时激活账户：

```mermaid
sequenceDiagram
    participant User as 用户
    participant App as 应用后端
    participant Auth as OwlAuth Runtime

    opt 通过邀请链接进入
        User->>App: 打开 /invite/{token}
        App->>App: 验证邀请，将令牌存入 HttpOnly Cookie
    end
    User->>App: 登录
    App->>Auth: startLogin（OIDC / GitHub / 邮件）
    Auth-->>App: 返回 handoff_code 和 state（换取令牌后调用 /users/me）
    App->>App: 按 (project_public_id, sub) 查找本地账户
    alt 已激活的成员
        App-->>User: 允许访问应用
    else 有效的待使用邀请（若绑定邮箱，verified_email 须匹配）
        App->>App: 在同一事务中核销邀请并激活账户与成员关系
        App-->>User: 允许访问应用
    else 无邀请且尚未获批
        App->>App: 创建候补账户（sub 和 verified_email）
        App-->>User: 显示候补页面，拒绝访问产品 API
    end
```

应用需要落实以下规则：

- **为每条产品路由校验本地权限：** 候补用户同样持有有效的 OwlAuth 访问令牌。产品路由须要求 `status == "active"` 或对应工作区的成员资格。`waitlisted` 用户仅可访问候补状态、`/me` 和接受邀请的端点。
- **在同一事务中核销邀请：** 在一个数据库事务中将邀请标记为已使用（`WHERE token_hash = $1 AND consumed_at IS NULL AND expires_at > now()`），并激活账户与成员关系。带条件的更新确保并发请求中只有一个能成功使用该邀请。
- **按 `verified_email` 匹配绑定邮箱的邀请：** 邀请面向指定邮箱时，在核销邀请前，将邀请邮箱与 `/users/me` 或 Server API 返回的 `projection.verified_email` 比对。
- **直接激活原有候补账户：** 运维人员批准候补用户，或已登录的候补用户成功接受邀请时，添加成员关系，并将现有的 `(project_public_id, sub)` 记录更新为 `active`。
- **限制公开登录入口的请求频率：** 当公开候补名单和无密码邮件登录同时启用时，在反向代理或登录发起端点按 IP 限流，保护 SMTP 配额。

## 3. 常见应用模式

### 多租户 B2B 工作区与 RBAC

让工作区共用一个 OwlAuth 项目，在应用数据库中保存 `organizations` 和 `memberships(project_public_id, user_id, org_id, role)`。同一个用户可以加入多个工作区，并在各工作区担任不同角色。新用户与现有用户采用相同的邀请接受流程。管理员需要检查某个邮箱是否已归属项目中的已验证用户时，可调用 `POST /v1/projects/{project_id}/users/lookup`。

### 多应用套件共享单点登录

将 Web 应用、管理门户、桌面客户端或配套 CLI 等入口分别注册为同一**项目**内的独立**应用**。各应用共享用户目录，支持由用户明确选择复用项目浏览器会话。分别配置各应用的 `allowed_origins`、`redirect_uris`、登录方式、投影字段和 Webhook 端点：

- 验证 JWT 时核对 `app_id`，或在检查令牌时传入 `expected_application_id`，确保令牌只能用于目标应用的后端。
- 使用 `POST /sessions/logout` 仅退出当前应用的会话。用户还需退出共享的项目浏览器会话时，调用 `POST /browser-logout/prepare`。

### 高风险操作与即时撤销

常规请求可用 JWKS 离线验证令牌，省去逐次网络请求。在令牌过期（`exp`）前，离线验证无法得知会话是否已撤销。对于修改账单、创建 API 密钥、提升角色权限、删除工作区等高风险操作，调用 `POST /v1/projects/{project_id}/tokens/introspect` 并传入 `expected_application_id`，实时检查用户与会话状态。收到 `user.projection.disabled` Webhook 后清除本地 BFF 会话。

### 关联、解除关联与合并账户

用户需要添加登录方式（`link`）、移除登录方式（`unlink`）或合并两个项目内用户（`merge`）时，先通过 Control 创建身份变更申请。将返回的托管界面 URL 发送给用户，让用户为所需的身份逐一提交证明，再在 Control 中确认变更。

执行 `merge` 后，OwlAuth 停用被合并的用户（`user.projection.disabled`），并更新保留的用户（`user.projection.updated`）。通过 `GET /v1/projects/{project_id}/users/{user_id}` 读取 `status: "merged"` 和 `merged_into_user_id`，以幂等方式将本地成员关系和用户拥有的记录迁移到保留的 `user_id`。

## 4. 使用 Server API 读取身份状态

在[控制台](web-surfaces.md)的**安全 → 服务端密钥（Security → Server Keys）**中创建项目服务端密钥，也可通过 CLI 执行 `owlauth server-key create`。该凭据仅返回一次，应保存到后端密钥管理系统。随后通过 Auth 监听器调用 Server API。

Server API 路径使用**内部资源 UUID**（`project_id`、`application_id`），Runtime SDK 和 JWT 声明使用**公开 ID**（`owl_prj_...`、`owl_app_...`）。检查令牌时，`expected_application_id` 接受任一形式的应用 ID。使用 `owlauth-server --openapi server` 导出完整的 OpenAPI 契约。

| HTTP 方法及路径（以 `/v1/projects/{project_id}` 为前缀） | 用途 |
| --- | --- |
| `GET /users` | 分页读取项目用户目录 |
| `POST /users/lookup` | 按已验证的邮箱查找用户（`{"email": "..."}`） |
| `GET /users/{user_id}` | 读取当前用户状态与修订号；用户已合并时返回合并目标 |
| `GET /applications/{application_id}/users/{user_id}` | 读取指定应用中的当前用户投影 |
| `POST /tokens/introspect` | 实时检查访问令牌（`token` 和可选的 `expected_application_id`） |

```sh
curl -fsS -H "Authorization: Bearer $PROJECT_SERVER_KEY" \
  "$AUTH_URL/v1/projects/$PROJECT_ID/users/$USER_ID"
```

## 5. 使用签名 Webhook 同步用户投影

为各应用配置投影字段，然后在控制台的**应用 → 对应应用 → Webhook（Applications → Your App → Webhooks）**中注册端点，也可通过 `owlauth webhook create` 注册。保存仅返回一次的签名密钥，执行测试投递，再启用端点。

可订阅以下事件：

- `user.projection.created`
- `user.projection.updated`
- `user.projection.disabled`

解析 JSON 前，用原始请求体验证每次投递：

- `owlauth-webhook-id`：事件 ID，用于幂等去重。
- `owlauth-webhook-timestamp`：以秒为单位的 Unix 时间戳，拒绝超出允许时间窗口的投递。
- `owlauth-webhook-signature`：以逗号分隔的候选签名，格式为 `v1=<unpadded-base64url-hmac-sha256>`。

将 base64url 格式的 Webhook 密钥解码为字节，用它对 `"{timestamp}.{event_id}.{raw_body}"` 计算 HMAC-SHA256。将计算结果与各 `v1=` 候选签名进行恒定时间比较；轮换期间可能同时使用两把有效密钥签名。按递增的修订号应用投影更新，需要重新同步时通过 `GET /applications/{application_id}/users/{user_id}` 读取当前投影。
