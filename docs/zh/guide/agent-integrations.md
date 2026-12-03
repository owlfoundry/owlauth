# CLI 与智能体集成

按任务选择运维入口：

- **控制台（`/console/`）：** 在浏览器中执行交互式操作，创建仅展示一次的敏感凭据。见[托管登录界面与控制台](web-surfaces.md)。
- **`owlauth` CLI：** 在脚本、CI 和终端中执行管理操作，固定并校验服务发现返回的部署身份。
- **远程 Control MCP：** 可选的 Streamable HTTP 端点，供需要部署级 Control 权限的智能体使用。

## 安装 CLI

macOS 和 Linux：

```sh
curl -fsSL https://raw.githubusercontent.com/owlfoundry/owlauth/main/scripts/install.sh | sh
```

Windows（PowerShell）：

```powershell
irm https://raw.githubusercontent.com/owlfoundry/owlauth/main/scripts/install.ps1 | iex
```

执行 `cargo install owlauth-cli` 可从 crates.io 下载源码并在本地构建。校验和验证、固定版本和自更新的说明见 [CLI README](https://github.com/owlfoundry/owlauth/blob/main/crates/owlauth-cli/README.md)。

## 固定部署身份并执行命令

先预览服务发现结果，核对部署身份，再使用 `--yes` 将其固定到配置：

```sh
owlauth profile add production --endpoint https://control.example.com
owlauth profile add production --endpoint https://control.example.com --yes
# Supply OWLAUTH_CONTROL_API_KEY via your secret manager or environment.
owlauth --profile production system
owlauth --profile production project list --limit 25
```

配置记录固定的部署身份和用于提供凭据的环境变量名。默认变量名是 `OWLAUTH_CONTROL_API_KEY`，可用 `--credential-env NAME` 指定其他名称。每次远程调用都先核对部署身份，再读取和发送密钥。

- 成功的命令向 stdout 写入一个 JSON 值，诊断信息写入 stderr。
- 分页列表接受 `--cursor` 和 `--limit`；需要核对修订号的更新接受 `--expected-revision`。
- 通过 `--client-secret-env NAME` 或 `--client-secret-stdin` 提供身份提供方的客户端密钥，通过 `--password-env NAME` 或 `--password-stdin` 提供 SMTP 密码。
- 创建项目服务端密钥、创建 Webhook 或轮换其密钥、发起身份变更时，可传入 `--idempotency-key`。
- 使用 `owlauth <group> <command> --help` 查看对应操作支持的参数。

## 远程 Control MCP

设置 `OWLAUTH_CONTROL_MCP_ENABLED=true`，在 Control 上启用 MCP。请求 `GET /.well-known/owlauth`，从响应的 `mcp_url` 获取端点（Control 上的 `/mcp`）。将 MCP 客户端配置为使用 **Streamable HTTP** 连接该 URL，并发送 `Authorization: Bearer <OWLAUTH_CONTROL_API_KEY>`。

MCP 提供经过审查的 Control 操作，沿用相同的授权、修订号和幂等规则。通过控制台或直接运行 CLI 处理原始凭据，包括上游提供方密钥、SMTP 密码、项目服务端密钥和 Webhook 密钥。智能体只应接触完成任务所需的凭据。
