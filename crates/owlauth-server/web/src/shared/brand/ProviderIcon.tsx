import { Mail, ShieldKeyhole } from "lucide-react";

interface ProviderIconProps {
  readonly provider: "github" | "oidc" | "email";
  readonly className?: string;
  readonly size?: number;
}

/** Decorative: the adjacent control supplies the provider's accessible name. */
export function ProviderIcon({ provider, className, size = 20 }: ProviderIconProps) {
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
  const Icon = provider === "oidc" ? ShieldKeyhole : Mail;
  return <Icon aria-hidden="true" focusable="false" size={size} className={className} />;
}
