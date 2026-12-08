import { LoaderCircle } from "lucide-react";
import type { ComponentPropsWithRef } from "react";

type ButtonVariant = "primary" | "secondary" | "quiet" | "danger";
type ButtonSize = "xs" | "sm" | "md" | "lg";

type ButtonProps = Omit<ComponentPropsWithRef<"button">, "style" | "dangerouslySetInnerHTML"> & {
  readonly variant?: ButtonVariant;
  readonly size?: ButtonSize;
  readonly fullWidth?: boolean;
  readonly busy?: boolean;
} & ({ readonly iconOnly: true; readonly "aria-label": string } | { readonly iconOnly?: false });

const variants: Record<ButtonVariant, string> = {
  primary: "border-transparent bg-owl-accent text-owl-accent-ink hover:bg-owl-accent-hover",
  secondary: "border-owl-border-strong bg-owl-surface text-owl-ink hover:bg-owl-surface-hover",
  quiet: "border-transparent text-owl-accent hover:bg-owl-accent-soft",
  danger: "border-transparent bg-owl-danger text-owl-danger-ink hover:bg-owl-danger/90",
};

const sizes: Record<ButtonSize, string> = {
  xs: "min-h-6 px-2 text-xs",
  sm: "min-h-8 px-2.5 text-xs",
  md: "min-h-10 px-3.5 text-sm",
  lg: "min-h-12 px-5 text-sm",
};

const iconSizes: Record<ButtonSize, string> = {
  xs: "size-6",
  sm: "size-8",
  md: "size-10",
  lg: "size-12",
};

export function Button({
  variant = "secondary",
  size = "md",
  fullWidth = false,
  iconOnly = false,
  busy = false,
  disabled = false,
  type = "button",
  children,
  className,
  ...props
}: ButtonProps) {
  const classes = [
    "inline-flex shrink-0 cursor-pointer items-center justify-center gap-2 rounded-md border font-semibold transition-colors",
    "disabled:cursor-not-allowed disabled:opacity-60 forced-colors:border-[ButtonText]",
    variants[variant],
    iconOnly ? iconSizes[size] : sizes[size],
    fullWidth && "w-full",
    className,
  ]
    .filter(Boolean)
    .join(" ");

  return (
    <button
      {...props}
      type={type}
      className={classes}
      disabled={disabled || busy}
      aria-busy={busy ? true : undefined}
    >
      {busy && (
        <LoaderCircle
          size={16}
          className="owl-spinner shrink-0 motion-safe:animate-spin"
          aria-hidden="true"
        />
      )}
      {!(iconOnly && busy) && children}
    </button>
  );
}
