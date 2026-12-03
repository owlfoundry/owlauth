# 部署

OwlAuth 以单个 Rust 二进制文件运行，使用 PostgreSQL 17 存储数据。预构建容器镜像 `ghcr.io/owlfoundry/owlauth` 面向 `linux/amd64`。ARM64 或其他目标平台可通过 `Dockerfile` 自行构建。生产环境请固定发布标签，例如 `ghcr.io/owlfoundry/owlauth:0.4.0`。

## 容器运行模式与健康检查

仓库根目录的 [`compose.yml`](https://github.com/owlfoundry/owlauth/blob/main/compose.yml) 启动 PostgreSQL 17 和 `all` 模式下的 `owlauth-server`。为便于本地试用，服务绑定到环回地址 `127.0.0.1:8080` 和 `127.0.0.1:8081`，并使用 `OWLAUTH_MIGRATION_MODE=auto`。

发布镜像默认使用 `OWLAUTH_MODE=auth`，监听 `0.0.0.0:8080`，内置的 `/health` 探针也使用端口 `8080`。运行 `control` 模式时，将 `OWLAUTH_CONTROL_LISTEN` 设为 `0.0.0.0:8081` 或所需的绑定地址。运行 `control` 模式或使用自定义端口时，在容器或编排平台中配置健康检查，探测实际监听端口的 `/health` 和 `/ready`。

## 监听地址、URL 与存储

| 设置 | 用途 |
| --- | --- |
| `OWLAUTH_MODE` | `all`（二进制文件默认值）、`auth`（镜像默认值）或 `control` |
| `OWLAUTH_AUTH_LISTEN`、`OWLAUTH_CONTROL_LISTEN` | 本地监听地址，默认为 `127.0.0.1:8080` 和 `127.0.0.1:8081`；容器内使用 `0.0.0.0:...` |
| `OWLAUTH_AUTH_URL`、`OWLAUTH_CONTROL_URL` | 对外访问的规范源 URL；环回地址以外使用 `https://...`，路径限于根路径 `/` |
| `OWLAUTH_DEPLOYMENT_ID` | 与密钥托管和 Control 服务发现绑定的稳定部署标识 |
| `OWLAUTH_DATABASE_URL` | 共用的 PostgreSQL 连接 URL，用作默认连接 |
| `OWLAUTH_RUNTIME_DATABASE_URL`、`OWLAUTH_SERVER_DATABASE_URL`、`OWLAUTH_CONTROL_DATABASE_URL` | 各服务使用最小权限角色的独立数据库连接 |
| `OWLAUTH_RUNTIME_POOL_SIZE`、`OWLAUTH_SERVER_POOL_SIZE`、`OWLAUTH_CONTROL_POOL_SIZE` | 各连接池的连接数上限，默认分别为 `20`、`10`、`10` |
| `OWLAUTH_MIGRATION_MODE`、`OWLAUTH_MIGRATION_DATABASE_URL` | `auto` 以模式所有者身份应用基线迁移；`verify`（默认）在启动时验证已应用的迁移记录 |

所有连接池须指向同一 PostgreSQL 主机、端口和数据库。生产环境按以下方式配置：

- 为 v1 基线结构准备一个全新的 PostgreSQL 17 数据库。
- 为 `runtime`、`server`、`control` 三个连接池分别配置数据库角色，并使用 `verify` 模式。`auto` 模式运行迁移时使用独立的模式所有者角色。各服务角色需要对 `public._sqlx_migrations` 的 `SELECT` 权限。
- 使用 CA 证书启用 PostgreSQL TLS 验证（`sslmode=verify-full`），按副本总数分配连接池容量。
- 在 Auth（`OWLAUTH_AUTH_URL`）前面的反向代理终止 HTTPS，将 Control（`OWLAUTH_CONTROL_URL`）限制在运维专用网络或 VPN 内。代理 Control 时保留已配置的 `Host` 请求头，以通过远程 MCP 的接入检查。
- 两个监听器都提供 `/health` 和 `/ready`。Auth 的就绪检查验证 Runtime 和 Server API 两个连接池，Control 验证自己的连接池。

## 密钥与敏感配置

| 设置 | 用途 |
| --- | --- |
| `OWLAUTH_RUNTIME_ROOT_KEYS` | Runtime 的信封加密和摘要保护 |
| `OWLAUTH_CUSTODY_ROOT_KEYS` | 本地软件密钥托管的信封加密保护 |
| `OWLAUTH_SERVER_KEY_DIGEST_KEYS` | 计算项目服务端密钥的凭据摘要 |
| `OWLAUTH_CONTROL_API_KEY` | 运行 Control 时必填：`owl_ctrl_v1_` 前缀加上采用无填充 base64url 编码的 32 字节密钥 |
| `OWLAUTH_CONTROL_MCP_ENABLED` | 默认为 `false`；在 Control 上启用 Streamable HTTP MCP |
| `OWLAUTH_EGRESS_CA_FILE` | 可选的 PEM 格式 CA 证书包，用于验证出站 HTTPS 和 SMTP 连接 |
| `OWLAUTH_ALLOW_HTTP_LOOPBACK_PROVIDERS` | 默认为 `false`；允许连接使用环回 HTTP 的上游提供方，用于本地测试 |

为每个信任域生成单独的 32 字节密钥：

```sh
key() { openssl rand 32 | openssl base64 -A | tr '+/' '-_' | tr -d '='; }
echo "OWLAUTH_RUNTIME_ROOT_KEYS=1:$(key)"
echo "OWLAUTH_CUSTODY_ROOT_KEYS=1:$(key)"
echo "OWLAUTH_SERVER_KEY_DIGEST_KEYS=1:$(key)"
echo "OWLAUTH_CONTROL_API_KEY=owl_ctrl_v1_$(key)"
```

每个密钥环接受逗号分隔的 `version:base64url` 条目，第一项用于写入新记录。轮换时先部署新密钥供读取，下次发布时再将它移到首位。只要存储记录仍引用旧版本，就保留对应密钥。将敏感值保存在密钥管理系统中，并将 PostgreSQL 数据与匹配的密钥环一同备份。

## 定期清理过期数据

定时运行分批清理命令。执行命令的数据库角色需要删除过期行的 `DELETE` 权限：

```sh
owlauth-server maintenance prune --batch-size 1000
```

命令按顺序读取 `OWLAUTH_CONTROL_DATABASE_URL`、`OWLAUTH_RUNTIME_DATABASE_URL`、`OWLAUTH_DATABASE_URL`，使用第一个已配置的 URL。验证迁移记录后，清理过期的证明、会话、投递和幂等记录，随后输出 JSON 报告。批次大小范围为 `1`–`10000`。凭据与网络边界见[安全](security.md)。
