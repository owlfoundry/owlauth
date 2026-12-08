import { Mail, ShieldKeyhole } from "lucide-react";

export interface ProviderIconProps {
  readonly provider: "google" | "github" | "oidc" | "email" | "feishu" | "lark";
  readonly className?: string;
  readonly size?: number;
}

export function providerBrandIcon(kind: "github" | "oidc" | "feishu", brand?: string | null) {
  if (kind === "oidc" && brand === "google") return "google";
  if (kind === "feishu" && brand === "lark") return "lark";
  return kind;
}

/** Decorative: the adjacent control supplies the provider's accessible name. */
export function ProviderIcon({ provider, className, size = 20 }: ProviderIconProps) {
  if (provider === "google") {
    return (
      <svg
        aria-hidden="true"
        focusable="false"
        width={size}
        height={size}
        viewBox="0 0 48 48"
        className={className}
      >
        <path
          fill="#EA4335"
          d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"
        />
        <path
          fill="#4285F4"
          d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.23 5.48-4.75 7.18l7.73 6C44.43 38.03 46.98 31.87 46.98 24.55z"
        />
        <path
          fill="#FBBC05"
          d="M10.53 28.59C10.05 27.14 9.78 25.6 9.78 24s.27-3.14.75-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24s.92 7.54 2.56 10.78l7.97-6.19z"
        />
        <path
          fill="#34A853"
          d="M24 48c6.48 0 11.93-2.13 15.91-5.8l-7.73-6c-2.15 1.45-4.92 2.3-8.18 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"
        />
      </svg>
    );
  }
  if (provider === "github") {
    return (
      <svg
        aria-hidden="true"
        focusable="false"
        width={size}
        height={size}
        viewBox="0 0 24 24"
        className={className}
      >
        <path
          fill="currentColor"
          d="M12 .75a11.25 11.25 0 0 0-3.56 21.92c.56.1.76-.24.76-.54l-.01-2.1c-3.13.68-3.79-1.33-3.79-1.33-.51-1.3-1.25-1.65-1.25-1.65-1.03-.7.08-.69.08-.69 1.14.08 1.73 1.16 1.73 1.16 1 1.72 2.63 1.23 3.27.94.1-.73.39-1.23.72-1.51-2.5-.28-5.13-1.25-5.13-5.57 0-1.23.44-2.24 1.16-3.03-.12-.28-.5-1.43.11-2.99 0 0 .95-.3 3.09 1.16a10.77 10.77 0 0 1 5.62 0c2.14-1.46 3.09-1.16 3.09-1.16.61 1.56.23 2.71.11 2.99.72.79 1.16 1.8 1.16 3.03 0 4.33-2.64 5.28-5.15 5.56.4.35.77 1.03.77 2.08v3.11c0 .3.2.65.77.54A11.25 11.25 0 0 0 12 .75Z"
        />
      </svg>
    );
  }
  if (provider === "feishu" || provider === "lark") {
    return (
      <svg
        aria-hidden="true"
        focusable="false"
        width={size}
        height={size}
        viewBox="0 0 24 24"
        className={className}
      >
        <path fill="#3370FF" d="M2 10h9l8.5-7L17 13a8 8 0 0 1-8 6H7l2-4z" />
        <path fill="#00BFA5" d="m9 15 13-8-3 10a7 7 0 0 1-6.7 5H5z" />
      </svg>
    );
  }
  const Icon = provider === "oidc" ? ShieldKeyhole : Mail;
  return <Icon aria-hidden="true" focusable="false" size={size} className={className} />;
}
