const localTime = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });

export function Timestamp({ value }: { readonly value: string | Date | null | undefined }) {
  const date = value == null ? null : new Date(value);
  if (date === null || Number.isNaN(date.getTime()))
    return <span aria-label="Not available">—</span>;
  const iso = date.toISOString();
  return (
    <time dateTime={iso} title={iso} className="font-mono text-xs tabular-nums">
      {localTime.format(date)}
    </time>
  );
}
