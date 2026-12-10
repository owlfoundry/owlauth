import { ChevronRight, LoaderCircle } from "lucide-react";
import type { ReactNode, Ref } from "react";

import { ProviderIcon } from "../../shared/brand/ProviderIcon";
import type { ProviderIconProps } from "../../shared/brand/ProviderIcon";
import { LastUsedBadge } from "./LastUsedBadge";

export function MethodButton({
  provider,
  children,
  badge,
  busy = false,
  disabled = false,
  onClick,
  ref,
}: {
  readonly provider: ProviderIconProps["provider"];
  readonly children: ReactNode;
  readonly badge?: string | undefined;
  readonly busy?: boolean;
  readonly disabled?: boolean;
  readonly onClick: () => void;
  readonly ref?: Ref<HTMLButtonElement>;
}) {
  return (
    <button
      type="button"
      ref={ref}
      className={`group flex min-h-11 w-full min-w-0 cursor-pointer items-center gap-3 rounded-lg border bg-owl-surface px-4 py-2.5 text-start text-sm font-semibold shadow-[0_1px_2px_rgb(19_32_28/0.04)] transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-owl-accent hover:bg-owl-surface-subtle disabled:cursor-not-allowed disabled:opacity-60 ${
        badge
          ? "border-owl-accent-border hover:border-owl-accent"
          : "border-owl-border-strong/85 hover:border-owl-border-strong"
      }`}
      disabled={disabled || busy}
      aria-busy={busy || undefined}
      onClick={onClick}
    >
      {busy ? (
        <LoaderCircle
          size={20}
          aria-hidden="true"
          className="owl-spinner shrink-0 motion-safe:animate-spin"
        />
      ) : (
        <ProviderIcon provider={provider} className="shrink-0" />
      )}
      <span className="min-w-0 flex-1 wrap-anywhere">{children}</span>
      {badge && (
        <>
          {" "}
          <LastUsedBadge>{badge}</LastUsedBadge>
        </>
      )}
      <ChevronRight
        size={15}
        aria-hidden="true"
        className="shrink-0 text-owl-subtle transition-transform rtl:-scale-x-100 group-hover:translate-x-0.5 rtl:group-hover:-translate-x-0.5 group-hover:text-owl-muted"
      />
    </button>
  );
}
