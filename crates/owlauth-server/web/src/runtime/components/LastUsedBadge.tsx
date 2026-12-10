export function LastUsedBadge({ children }: { readonly children: string }) {
  return (
    <span className="shrink-0 rounded-full border border-owl-accent-border bg-owl-accent-soft px-2 py-0.5 text-[11px] font-medium text-owl-accent">
      {children}
    </span>
  );
}
