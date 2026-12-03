---
layout: home
hero:
  name: OwlAuth
  text: 面向应用的自托管身份验证服务
  tagline: 基于 PostgreSQL 按项目管理登录、会话和用户身份，内置登录界面和管理控制台。
  image:
    src: /favicon.svg
    alt: OwlAuth
  actions:
    - theme: brand
      text: 快速入门
      link: /zh/guide/getting-started
    - theme: alt
      text: 登录界面与控制台
      link: /zh/guide/web-surfaces
    - theme: alt
      text: 了解架构
      link: /zh/guide/architecture
features:
  - title: 按项目管理用户身份
    details: 同一项目的应用共享用户目录。每个项目独立管理 Ed25519 签名密钥和会话，支持 OIDC、GitHub 和无密码邮件登录。
  - title: 内置登录界面与控制台
    details: Rust 服务端直接提供托管登录界面（/auth/）和控制台（/console/），并通过严格的 CSP 禁止内联脚本和样式。
  - title: Server API 与 Webhook
    details: 使用项目服务端密钥读取当前用户记录和应用用户投影，并实时检查令牌状态。用户投影变更时可接收签名 Webhook 事件。
  - title: SDK、CLI 与远程 MCP
    details: 使用 TypeScript、Python 或 Rust Runtime SDK 集成应用，通过固定部署身份的 CLI 或远程 MCP 实现管理自动化。
---
