import { useRuntimeT } from "../i18n";
import { useEffect, useRef } from "react";
import type { ReactNode } from "react";

import { LanguageSwitcher } from "../../shared/ui";
import { OwlAuthMark } from "../../shared/brand/OwlAuthMark";

export function useHeadingFocus(key: string) {
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    heading.current?.focus();
  }, [key]);
  return heading;
}

interface HostedShellProps {
  readonly projectName?: string | undefined;
  readonly title: string;
  readonly subtitle: string;
  readonly wide?: boolean;
  readonly terminal?: boolean;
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
  const heading = useHeadingFocus("hosted-title");
  return (
    <main className="owl-technical-grid grid min-h-dvh place-items-center px-3 py-6 font-sans sm:px-6 sm:py-10">
      <div className={`w-full min-w-0 ${wide ? "max-w-[38rem]" : "max-w-[26.5rem]"}`}>
        <section
          aria-labelledby="hosted-title"
          className="overflow-hidden rounded-lg border border-owl-border bg-owl-surface shadow-[0_12px_32px_-12px_rgb(19_32_28/0.12),0_1px_3px_rgb(19_32_28/0.05)]"
        >
          <div className="h-[3px] bg-owl-accent" aria-hidden="true" />
          <div className="p-6 sm:p-8">
            <header className="min-w-0 wrap-anywhere" aria-live={terminal ? "polite" : undefined}>
              {projectName !== undefined && <p className="owl-marker-label mb-3">{projectName}</p>}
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
          <span className="inline-flex items-center gap-2">
            <OwlAuthMark size={18} />
            {t("securedBy")}
          </span>
          <LanguageSwitcher />
        </footer>
      </div>
    </main>
  );
}
