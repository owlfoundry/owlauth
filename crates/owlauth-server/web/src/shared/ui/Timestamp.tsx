import { useLocale, useSharedT } from "../i18n";
import { formatDateTime } from "../i18n/format";

export function Timestamp({ value }: { readonly value: string | Date | null | undefined }) {
  const t = useSharedT();
  const { locale } = useLocale();
  const date = value == null ? null : new Date(value);
  if (date === null || Number.isNaN(date.getTime()))
    return <span aria-label={t("notAvailable")}>—</span>;
  const iso = date.toISOString();
  return (
    <time dateTime={iso} title={iso} className="font-mono text-xs tabular-nums">
      {formatDateTime(date, locale)}
    </time>
  );
}
