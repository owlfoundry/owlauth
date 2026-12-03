# 托管登录界面与控制台

`owlauth-server` 在不同的监听器上提供两个内置 Web 应用。两者均使用严格的 CSP：`script-src 'self'; style-src 'self'`，并内置英文和简体中文界面（支持 `?lang=en` / `?lang=zh-CN`、浏览器语言自动识别与页面内切换）。

| 界面 | 监听器与路径 | 使用者 | 会话凭据 |
| --- | --- | --- | --- |
| 托管登录界面 | Auth（`/auth/`） | 登录、确认邮箱、退出登录或证明身份的用户 | 限定在当前事务的 Runtime `HttpOnly` Cookie 和 CSRF 防护 |
| 控制台 | Control（`/console/`） | 部署运维人员 | 运维 API 密钥仅保存在页面内存中 |

## 控制台（`/console/`）

打开 Control 监听器上的 `/console/`（本地快速入门使用 `http://localhost:8081/console/`），输入 `OWLAUTH_CONTROL_API_KEY` 解锁。

![OwlAuth 控制台的项目工作区](/images/control-console-zh.png)

- **部署管理：** 创建和切换项目，管理部署级 SMTP 后备配置，并在系统状态页面查看可用功能。
- **项目与应用配置：** 设置应用允许的来源、重定向 URI 和用户投影字段，分配上游身份提供方（GitHub 或 OIDC，OIDC 支持预检签发者），并配置无密码邮件登录策略和项目 SMTP。
- **密钥、用户与 Webhook：** 轮换或撤销 Ed25519 签名密钥，签发或撤销项目服务端密钥，查看用户身份和活跃会话，创建并确认两阶段身份变更（`link`、`unlink`、`merge`），管理签名 Webhook 端点并测试或重放投递。
- **凭据保存在内存中：** 运维密钥仅保存在 JavaScript 闭包内存中。锁定控制台、收到 `401`、重新加载或离开页面（`pagehide`/bfcache）时，立即清除凭据及所有查询缓存。关闭展示对话框前，须确认已处理仅展示一次的项目服务端密钥或 Webhook 密钥。

## 托管登录界面（`/auth/`）

通过 `hosted_url` 打开对应的托管事务。应用使用 [Runtime SDK](sdks.md) 发起登录或准备浏览器退出登录时会收到此 URL。运维人员在 Control 发起身份变更时也会收到此 URL。直接访问 `/auth/` 会显示空闲状态页。

![OwlAuth 托管登录界面展示邮件、GitHub 和 OIDC 登录方式](/images/hosted-auth-zh.png)

- **登录（`/auth/interactions/{id}`）：** 显示应用启用的身份提供方和无密码邮件登录方式（验证码或登录链接）。已有可用的浏览器会话时，用户可以明确选择复用。
- **邮件登录链接（`/auth/email/confirm/{challenge}`）：** `GET` 请求显示确认页面。用户点击确认按钮后才消耗邮箱证明，避免自动链接扫描完成登录。
- **浏览器退出登录（`/auth/browser-logout/{preparation}`）：** 用户确认后，结束共享的项目浏览器会话并撤销关联的应用会话。仅退出应用会话时，共享的项目浏览器会话仍然有效。
- **身份证明（`/auth/identity-mutations/{intent}`）：** 引导用户为操作所需的每个身份提交证明（`link`、`unlink`、`merge`），完成后由 Control 确认并应用变更。
- **恢复页面：** 访问已过期、已使用、已取消或不可用的链接时，在同源、严格 CSP 下显示带 OwlAuth 品牌的恢复页面。
