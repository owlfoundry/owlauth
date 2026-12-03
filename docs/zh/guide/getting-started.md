# 快速入门

启动 OwlAuth 和 PostgreSQL 17，在控制台中创建项目和应用，然后走完一次登录流程。

## 1. 启动 OwlAuth 和 PostgreSQL

在仓库根目录执行以下命令。[`compose.yml`](https://github.com/owlfoundry/owlauth/blob/main/compose.yml) 会启动 PostgreSQL 17 和 `all` 模式下的 `owlauth-server`（Auth 使用 `:8080`，Control 使用 `:8081`）。首次配置时，在 `.env.quickstart` 中生成数据库密码和四个独立的 32 字节随机密钥：

```sh
key() { openssl rand 32 | openssl base64 -A | tr '+/' '-_' | tr -d '='; }
cat > .env.quickstart <<EOF
POSTGRES_PASSWORD=$(key)
OWLAUTH_DEPLOYMENT_ID=local-quickstart
OWLAUTH_RUNTIME_ROOT_KEYS=1:$(key)
OWLAUTH_CUSTODY_ROOT_KEYS=1:$(key)
OWLAUTH_SERVER_KEY_DIGEST_KEYS=1:$(key)
OWLAUTH_CONTROL_API_KEY=owl_ctrl_v1_$(key)
EOF

docker compose --env-file .env.quickstart up -d
```

检查两个监听端口是否就绪：

```sh
curl -fsS http://127.0.0.1:8080/ready
curl -fsS http://127.0.0.1:8081/ready
```

从源码构建并运行时，依次执行 `make install`、`cp .env.example .env` 和 `make dev`。详见 [CONTRIBUTING.md](https://github.com/owlfoundry/owlauth/blob/main/CONTRIBUTING.md)。

## 2. 在控制台中创建项目和应用

1. 打开 **`http://localhost:8081/console/`**，粘贴 `.env.quickstart` 中的 `OWLAUTH_CONTROL_API_KEY` 解锁控制台。
2. 点击**创建项目（Create Project）**，输入名称（例如 `Acme`），然后打开该项目。
3. 进入**应用 → 创建应用（Applications → Create Application）**，填写：
   - **允许的来源（Allowed origins）：** `http://localhost:3000`
   - **重定向 URI（Redirect URIs）：** `http://localhost:3000/auth/callback`
   - **投影字段（Projection fields）：** `display_name`、`verified_email`
4. 复制项目**公开 ID**（`owl_prj_...`）、应用**公开 ID**（`owl_app_...`）和**可公开密钥（Publishable Key）**（`owl_pk_...`）。
5. 为应用启用一种登录方式：
   - **上游身份提供方（GitHub 或 OIDC）：** 进入**身份验证 → 提供方（Authentication → Providers）**添加提供方，将页面显示的回调 URI（`http://localhost:8080/projects/<project_public_id>/auth/callback/<provider_key>`）注册到身份提供方，再到**应用 → 对应应用 → 身份验证（Applications → Your App → Authentication）**为应用分配该提供方。
   - **无密码邮件登录：** 进入**身份验证 → 无密码邮件（Authentication → Passwordless Email）**，配置并测试一个启用的 SMTP 服务，开启项目的邮件登录策略（一次性验证码、邮件登录链接或两者），再到**应用 → 对应应用 → 身份验证（Applications → Your App → Authentication）**启用邮件登录。

### 通过 CLI 创建资源

安装 `owlauth`（见 [CLI 与智能体集成](agent-integrations.md)），固定本地 Control 端点的部署身份，再从终端创建项目和应用：

```sh
set -a && . ./.env.quickstart && set +a
owlauth profile add local --endpoint http://localhost:8081
owlauth profile add local --endpoint http://localhost:8081 --yes
owlauth --profile local project create --name Acme
owlauth --profile local application create "$PROJECT_ID" \
  --name Web \
  --allowed-origins http://localhost:3000 \
  --redirect-uris http://localhost:3000/auth/callback
```

Control 命令使用内部 UUID（`id`）。Runtime SDK 使用公开 ID（`owl_prj_...`、`owl_app_...`）。

## 3. 完成首次登录

检查 Auth 是否提供应用的公开配置：

```sh
curl -fsS --get --data-urlencode "application_id=$APPLICATION_PUBLIC_ID" \
  "http://localhost:8080/v1/projects/$PROJECT_PUBLIC_ID/auth/config"
```

1. 使用 [Runtime SDK](sdks.md) 发起登录。本地开发使用环回 HTTP 时，在 TypeScript 中启用 `allowInsecureHttp`。SDK 指南列出了 Python 和 Rust 的对应设置。
2. 将用户浏览器重定向到 `startLogin` 返回的 `hosted_url`（`http://localhost:8080/auth/interactions/...`），在[托管登录界面](web-surfaces.md)完成登录。
3. OwlAuth 将浏览器重定向到 `http://localhost:3000/auth/callback`，并附带 `handoff_code` 和 `state`。在回调处理程序中，将完整 URL 和待完成的登录记录传给 `completeLogin`，换取访问令牌和刷新令牌，再调用 `currentUser` 读取当前用户。

运行 `docker compose --env-file .env.quickstart down` 停止服务。加上 `-v` 会删除本地 PostgreSQL 数据卷。
