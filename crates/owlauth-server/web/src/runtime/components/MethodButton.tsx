import { LoaderCircle } from "lucide-react";
import type { ReactNode, Ref } from "react";

import { ProviderIcon } from "../../shared/brand/ProviderIcon";

export function MethodButton({
  provider,
  children,
  busy = false,
  disabled = false,
  onClick,
  ref,
}: {
  readonly provider: "github" | "oidc" | "email";
  readonly children: ReactNode;
  readonly busy?: boolean;
  readonly disabled?: boolean;
  readonly onClick: () => void;
  readonly ref?: Ref<HTMLButtonElement>;
}) {
  return (
    <button
      type="button"
      ref={ref}
      className="flex min-h-11 w-full min-w-0 items-center gap-3 rounded-md border border-owl-border-strong bg-owl-surface px-4 py-2 text-left text-sm font-semibold hover:bg-owl-surface-hover disabled:cursor-not-allowed disabled:opacity-60"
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
      <span className="min-w-0 wrap-anywhere">{children}</span>
    </button>
  );
}
