# 托管登录界面与控制台

`owlauth-server` 在不同的监听器上提供两个内置 Web 应用。两者均使用严格的 CSP：`script-src 'self'; style-src 'self'`，并内置英文和简体中文界面（支持 `?lang=en` / `?lang=zh-CN`、浏览器语言自动识别与页面内切换）。

| 界面 | 监听器与路径 | 使用者 | 会话凭据 |
| --- | --- | --- | --- |
| 托管登录界面 | Auth（`/auth/`） | 登录、确认邮箱、退出登录或证明身份的用户 | 限定在当前事务的 Runtime `HttpOnly` Cookie 和 CSRF 防护 |
| 控制台 | Control（`/console/`） | 部署运维人员 | 有效期为 24 小时的签名 `HttpOnly` 会话 Cookie |

## 控制台（`/console/`）

打开 Control 监听器上的 `/console/`（本地快速入门使用 `http://localhost:8081/console/`），输入 `OWLAUTH_CONTROL_API_KEY` 解锁。

![OwlAuth 控制台的项目工作区](/images/control-console-zh.png)

- **部署管理：** 创建和切换项目，管理部署级 SMTP 后备配置，并在系统状态页面查看可用功能。
- **项目与应用配置：** 设置应用的网站来源、重定向 URI 和用户资料字段。在**快速接入**中复制认证服务地址、公开 ID 和 SDK 公开密钥。使用回调预览[配置 Google、GitHub 或自定义 OIDC](providers.md)，然后将登录方式关联到应用。
- **密钥、用户与 Webhook：** 轮换或撤销 Ed25519 签名密钥，签发或撤销项目服务端密钥，查看用户身份和活跃会话，创建并确认两阶段身份变更（`link`、`unlink`、`merge`），管理签名 Webhook 端点并测试或重放投递。
- **控制台会话：** 仅在解锁时提交操作员密钥，Web 应用不会保存该密钥。签名的 `HttpOnly; SameSite=Strict` Cookie 可跨刷新和标签页使用，有效期为 24 小时；轮换操作员密钥会使旧会话失效。使用共享设备时，点击**锁定控制台**清除 Cookie 和本地查询缓存。仅展示一次的凭据仍需要明确确认。

## 托管登录界面（`/auth/`）

通过 `hosted_url` 打开对应的托管事务。应用使用 [Runtime SDK](sdks.md) 发起登录或准备浏览器退出登录时会收到此 URL。运维人员在 Control 发起身份变更时也会收到此 URL。直接访问 `/auth/` 会显示空闲状态页。

![OwlAuth 托管登录界面展示邮件、GitHub 和 OIDC 登录方式](/images/hosted-auth-zh.png)

- **登录（`/auth/interactions/{id}`）：** 页面显示应用名称及已启用的身份提供商；启用邮箱登录时可直接输入邮箱。已有浏览器会话时，用户可以在顶部卡片中选择复用。
- **邮件登录链接（`/auth/email/confirm/{challenge}`）：** `GET` 请求显示确认页面。用户点击确认按钮后才消耗邮箱证明，避免自动链接扫描完成登录。
- **浏览器退出登录（`/auth/browser-logout/{preparation}`）：** 用户确认后，结束共享的项目浏览器会话并撤销关联的应用会话。仅退出应用会话时，共享的项目浏览器会话仍然有效。
- **身份证明（`/auth/identity-mutations/{intent}`）：** 引导用户为操作所需的每个身份提交证明（`link`、`unlink`、`merge`），完成后由 Control 确认并应用变更。
- **恢复页面：** 访问已过期、已使用、已取消或不可用的链接时，在同源、严格 CSP 下显示带 OwlAuth 品牌的恢复页面。
