import { defineConfig } from "vitepress";

export default defineConfig({
  title: "OwlAuth",
  description:
    "Self-hosted, project-scoped authentication and identity infrastructure backed by PostgreSQL",
  cleanUrls: true,
  vite: {
    build: {
      // Mermaid loads on diagram pages only; its largest lazy chunk is about 691 kB.
      chunkSizeWarningLimit: 700,
    },
  },
  sitemap: {
    hostname: "https://owlauth-docs.owlfoundry.org",
  },
  head: [
    ["link", { rel: "icon", type: "image/svg+xml", href: "/favicon.svg" }],
    ["meta", { name: "theme-color", content: "#0f766e" }],
  ],
  markdown: {
    config(markdown) {
      const defaultFence = markdown.renderer.rules.fence;
      markdown.renderer.rules.fence = (
        tokens,
        index,
        options,
        environment,
        renderer,
      ) => {
        const token = tokens[index];
        if (token.info.trim().split(/\s+/, 1)[0] === "mermaid") {
          const encoded = encodeURIComponent(token.content);
          return `<MermaidDiagram encoded="${encoded}"></MermaidDiagram>`;
        }
        return (
          defaultFence?.(tokens, index, options, environment, renderer) ?? ""
        );
      };
    },
  },
  locales: {
    root: {
      label: "English",
      lang: "en-US",
    },
    zh: {
      label: "简体中文",
      lang: "zh-CN",
      link: "/zh/",
      title: "OwlAuth",
      titleTemplate: ":title | OwlAuth 文档",
      description:
        "基于 PostgreSQL 的自托管身份验证服务，按项目管理登录、会话和用户身份。",
      themeConfig: {
        nav: [
          { text: "入门", link: "/zh/guide/getting-started" },
          { text: "登录界面与控制台", link: "/zh/guide/web-surfaces" },
          { text: "部署", link: "/zh/guide/deployment" },
          { text: "SDK", link: "/zh/guide/sdks" },
          { text: "CLI 与 MCP", link: "/zh/guide/agent-integrations" },
        ],
        sidebar: [
          {
            text: "入门",
            items: [
              { text: "快速入门", link: "/zh/guide/getting-started" },
              { text: "部署", link: "/zh/guide/deployment" },
            ],
          },
          {
            text: "产品",
            items: [
              { text: "托管登录界面与控制台", link: "/zh/guide/web-surfaces" },
              { text: "配置身份提供商", link: "/zh/guide/providers" },
              { text: "架构", link: "/zh/guide/architecture" },
            ],
          },
          {
            text: "集成",
            items: [
              { text: "Runtime SDK", link: "/zh/guide/sdks" },
              { text: "构建 SaaS 应用", link: "/zh/guide/building-saas" },
              { text: "CLI 与智能体集成", link: "/zh/guide/agent-integrations" },
            ],
          },
          {
            text: "运维",
            items: [{ text: "安全", link: "/zh/guide/security" }],
          },
        ],
        outline: { label: "页面导航" },
        docFooter: { prev: "上一页", next: "下一页" },
        returnToTopLabel: "返回顶部",
        sidebarMenuLabel: "菜单",
        darkModeSwitchLabel: "外观",
        lightModeSwitchTitle: "切换到浅色模式",
        darkModeSwitchTitle: "切换到深色模式",
        langMenuLabel: "切换语言",
        skipToContentLabel: "跳转到正文",
        notFound: {
          title: "页面未找到",
          quote: "请检查网址，或返回首页继续浏览。",
          linkLabel: "返回文档首页",
          linkText: "返回首页",
        },
        footer: {
          message: "本项目采用 BSD 3-Clause 许可证。",
          copyright: "版权所有 © 2026 OwlFoundry",
        },
      },
    },
  },
  themeConfig: {
    logo: "/favicon.svg",
    nav: [
      { text: "Guide", link: "/guide/getting-started" },
      { text: "UI & Console", link: "/guide/web-surfaces" },
      { text: "Deployment", link: "/guide/deployment" },
      { text: "SDKs", link: "/guide/sdks" },
      { text: "CLI & MCP", link: "/guide/agent-integrations" },
    ],
    sidebar: [
      {
        text: "Start",
        items: [
          { text: "Getting started", link: "/guide/getting-started" },
          { text: "Deployment", link: "/guide/deployment" },
        ],
      },
      {
        text: "Product",
        items: [
          {
            text: "Hosted UI & Control Console",
            link: "/guide/web-surfaces",
          },
          { text: "Configure identity providers", link: "/guide/providers" },
          { text: "Architecture", link: "/guide/architecture" },
        ],
      },
      {
        text: "Integrate",
        items: [
          { text: "Runtime SDKs", link: "/guide/sdks" },
          { text: "Building a SaaS", link: "/guide/building-saas" },
          {
            text: "CLI & agent integrations",
            link: "/guide/agent-integrations",
          },
        ],
      },
      {
        text: "Operate",
        items: [{ text: "Security", link: "/guide/security" }],
      },
    ],
    socialLinks: [
      { icon: "github", link: "https://github.com/owlfoundry/owlauth" },
    ],
    search: {
      provider: "local",
      options: {
        locales: {
          zh: {
            translations: {
              button: { buttonText: "搜索文档", buttonAriaLabel: "搜索文档" },
              modal: {
                displayDetails: "显示详情",
                resetButtonTitle: "清空搜索",
                backButtonTitle: "关闭搜索",
                noResultsText: "没有找到结果",
                footer: {
                  selectText: "打开",
                  selectKeyAriaLabel: "回车键",
                  navigateText: "切换结果",
                  navigateUpKeyAriaLabel: "向上箭头键",
                  navigateDownKeyAriaLabel: "向下箭头键",
                  closeText: "关闭",
                  closeKeyAriaLabel: "Esc 键",
                },
              },
            },
          },
        },
      },
    },
    footer: {
      message: "Released under the BSD 3-Clause License.",
      copyright: "Copyright © 2026 OwlFoundry",
    },
  },
});
