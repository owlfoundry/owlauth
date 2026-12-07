import { useRuntimeT } from "../i18n";
import { AlertCircle, CheckCircle2, Info } from "lucide-react";
import { useContext, useEffect, useRef } from "react";
import type { ReactNode } from "react";

import { LanguageSwitcher } from "../../shared/ui";
import { PresentationContext } from "../presentation";
import { OwlAuthMark } from "../../shared/brand/OwlAuthMark";

export function useHeadingFocus(key: string) {
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    heading.current?.focus();
  }, [key]);
  return heading;
}

const terminalStyles = {
  success: {
    icon: CheckCircle2,
    accent: "bg-owl-success",
    badge: "bg-owl-success-soft text-owl-success",
  },
  neutral: { icon: Info, accent: "bg-owl-info", badge: "bg-owl-info-soft text-owl-info" },
  danger: {
    icon: AlertCircle,
    accent: "bg-owl-danger",
    badge: "bg-owl-danger-soft text-owl-danger",
  },
} as const;
export type TerminalTone = keyof typeof terminalStyles;

interface HostedShellProps {
  readonly projectName?: string | undefined;
  readonly title: string;
  readonly subtitle: string;
  readonly wide?: boolean;
  readonly terminal?: TerminalTone;
  readonly children?: ReactNode;
}

export function HostedShell({
  projectName,
  title,
  subtitle,
  wide,
  terminal,
  children,
}: HostedShellProps) {
  const t = useRuntimeT();
  const presentation = useContext(PresentationContext);
  const heading = useHeadingFocus("hosted-title");
  const terminalStyle = terminal === undefined ? undefined : terminalStyles[terminal];
  const Icon = terminalStyle?.icon;
  return (
    <main className="owl-technical-grid owl-hosted-shell grid min-h-dvh place-items-center px-3 py-6 font-sans sm:px-6 sm:py-10">
      <div className={`w-full min-w-0 ${wide ? "max-w-[38rem]" : "max-w-[26.5rem]"}`}>
        <section
          aria-labelledby="hosted-title"
          className="overflow-hidden rounded-xl border border-owl-border bg-owl-surface shadow-[0_20px_50px_-20px_rgb(19_32_28/0.23),0_2px_6px_rgb(19_32_28/0.06)]"
        >
          <div
            className={`h-[3px] ${terminalStyle?.accent ?? "bg-owl-accent"}`}
            aria-hidden="true"
          />
          <div className="p-6 sm:p-8">
            <header className="min-w-0 wrap-anywhere" aria-live={terminal ? "polite" : undefined}>
              {Icon && (
                <span
                  className={`mb-3 grid size-10 place-items-center rounded-lg ${terminalStyle.badge}`}
                >
                  <Icon size={21} aria-hidden="true" />
                </span>
              )}
              {projectName !== undefined && (
                <p className="owl-marker-label mb-3">
                  <bdi>{projectName}</bdi>
                </p>
              )}
              <h1
                ref={heading}
                id="hosted-title"
                tabIndex={-1}
                className="text-2xl font-semibold tracking-tight text-owl-ink focus:outline-none"
              >
                {title}
              </h1>
              {subtitle !== "" && (
                <p className="mt-2 text-sm leading-relaxed text-owl-muted">{subtitle}</p>
              )}
            </header>
            {children != null && <div className="mt-6 min-w-0">{children}</div>}
          </div>
        </section>
        <footer className="mt-4 flex flex-wrap items-center justify-center gap-x-3 gap-y-2 text-xs font-medium text-owl-muted">
          {presentation.show_powered_by && (
            <span className="inline-flex items-center gap-2">
              <OwlAuthMark size={18} />
              {t("securedBy")}
            </span>
          )}
          <LanguageSwitcher />
        </footer>
      </div>
    </main>
  );
}
