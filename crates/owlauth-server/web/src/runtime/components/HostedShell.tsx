import { useEffect, useRef } from "react";
import type { ReactNode } from "react";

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
  const heading = useHeadingFocus(title);
  return (
    <main className="owl-technical-grid grid min-h-dvh place-items-center px-3 py-6 font-sans sm:px-6 sm:py-10">
      <div className={`w-full min-w-0 ${wide ? "max-w-[38rem]" : "max-w-[26.5rem]"}`}>
        <section
          aria-labelledby="hosted-title"
          className="rounded-lg border border-owl-border bg-owl-surface p-6 shadow-[0_12px_32px_-12px_rgb(19_32_28/0.12)] sm:p-8"
        >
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
        </section>
        <footer className="mt-4 flex items-center justify-center gap-2 text-xs font-medium text-owl-muted">
          <OwlAuthMark size={18} />
          Secured by OwlAuth
        </footer>
      </div>
    </main>
  );
}
