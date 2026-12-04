interface OwlAuthMarkProps {
  readonly className?: string | undefined;
  readonly size?: number | undefined;
}

export function OwlAuthMark({ className, size = 32 }: OwlAuthMarkProps) {
  return (
    <svg
      aria-hidden="true"
      className={className}
      width={size}
      height={size}
      viewBox="0 0 64 64"
      focusable="false"
    >
      <rect width="64" height="64" rx="15" fill="var(--owl-ink)" />
      <path
        fill="var(--owl-canvas)"
        fillRule="evenodd"
        d="M14 16 32 26 50 16v16.5C50 42.8 42.2 50.1 32 51.8 21.8 50.1 14 42.8 14 32.5V16Zm5.6 9.5v7c0 6.9 5.3 12.2 12.4 13.6 7.1-1.4 12.4-6.7 12.4-13.6v-7L32 32.4 19.6 25.5Z"
      />
      <circle cx="24.6" cy="34.1" r="3.9" fill="var(--owl-canvas)" />
      <circle cx="39.4" cy="34.1" r="3.9" fill="var(--owl-canvas)" />
      <path fill="#2dd4bf" d="m32 35.2 3.4 4.5-3.4 4.7-3.4-4.7 3.4-4.5Z" />
    </svg>
  );
}
