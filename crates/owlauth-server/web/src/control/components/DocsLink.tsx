import type { ReactNode } from "react";
import { useLocale } from "../../shared/i18n";

type Topic = "web" | "google" | "github" | "feishu" | "oidc" | "sdks" | "saas" | "security";

export function DocsLink({
  topic,
  children,
}: {
  readonly topic: Topic;
  readonly children: ReactNode;
}) {
  const { locale } = useLocale();
  const chinese = locale === "zh-CN" || locale === "zh-TW";
  switch (topic) {
    case "web":
      return (
        <DocsAnchor
          href={
            chinese
              ? "https://owlauth-docs.owlfoundry.org/zh/guide/web-surfaces"
              : "https://owlauth-docs.owlfoundry.org/guide/web-surfaces"
          }
        >
          {children}
        </DocsAnchor>
      );
    case "google":
      return (
        <DocsAnchor
          href={
            chinese
              ? "https://owlauth-docs.owlfoundry.org/zh/guide/providers#google"
              : "https://owlauth-docs.owlfoundry.org/guide/providers#google"
          }
        >
          {children}
        </DocsAnchor>
      );
    case "github":
      return (
        <DocsAnchor
          href={
            chinese
              ? "https://owlauth-docs.owlfoundry.org/zh/guide/providers#github"
              : "https://owlauth-docs.owlfoundry.org/guide/providers#github"
          }
        >
          {children}
        </DocsAnchor>
      );
    case "feishu":
      return (
        <DocsAnchor
          href={
            chinese
              ? "https://owlauth-docs.owlfoundry.org/zh/guide/providers#feishu-lark"
              : "https://owlauth-docs.owlfoundry.org/guide/providers#feishu-lark"
          }
        >
          {children}
        </DocsAnchor>
      );
    case "oidc":
      return (
        <DocsAnchor
          href={
            chinese
              ? "https://owlauth-docs.owlfoundry.org/zh/guide/providers#custom-oidc"
              : "https://owlauth-docs.owlfoundry.org/guide/providers#custom-oidc"
          }
        >
          {children}
        </DocsAnchor>
      );
    case "sdks":
      return (
        <DocsAnchor
          href={
            chinese
              ? "https://owlauth-docs.owlfoundry.org/zh/guide/sdks"
              : "https://owlauth-docs.owlfoundry.org/guide/sdks"
          }
        >
          {children}
        </DocsAnchor>
      );
    case "security":
      return (
        <DocsAnchor
          href={
            chinese
              ? "https://owlauth-docs.owlfoundry.org/zh/guide/security"
              : "https://owlauth-docs.owlfoundry.org/guide/security"
          }
        >
          {children}
        </DocsAnchor>
      );
    case "saas":
      return (
        <DocsAnchor
          href={
            chinese
              ? "https://owlauth-docs.owlfoundry.org/zh/guide/building-saas"
              : "https://owlauth-docs.owlfoundry.org/guide/building-saas"
          }
        >
          {children}
        </DocsAnchor>
      );
  }
}

function DocsAnchor({ href, children }: { readonly href: string; readonly children: ReactNode }) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className="text-sm font-medium text-owl-accent underline underline-offset-4"
    >
      {children}
    </a>
  );
}
