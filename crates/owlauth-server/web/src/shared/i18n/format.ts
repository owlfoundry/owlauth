import type { Locale } from "./locale";

export type MessageParams = Readonly<Record<string, string | number>>;
const placeholder = /\{([A-Za-z][\w]*)\}/gu;

export function interpolate(template: string, params: MessageParams = {}): string {
  return template.replace(placeholder, (match, key: string) =>
    Object.hasOwn(params, key) ? String(params[key]) : match,
  );
}

const dateFormatters = new Map<Locale, Intl.DateTimeFormat>();

export function formatDateTime(value: string | Date, locale: Locale): string | undefined {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return undefined;
  let formatter = dateFormatters.get(locale);
  if (!formatter) {
    formatter = new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short" });
    dateFormatters.set(locale, formatter);
  }
  return formatter.format(date);
}

const units = [
  [86_400, "d", "天"],
  [3_600, "h", "小时"],
  [60, "m", "分"],
  [1, "s", "秒"],
] as const;

export function formatDuration(seconds: number, locale: Locale): string {
  if (!Number.isSafeInteger(seconds) || seconds < 0) return "—";
  let remaining = seconds;
  const parts: string[] = [];
  for (const [divisor, english, chinese] of units) {
    const count = Math.floor(remaining / divisor);
    if (count > 0) parts.push(`${String(count)}${locale === "en" ? english : chinese}`);
    remaining %= divisor;
  }
  return parts.join(" ") || (locale === "en" ? "0s" : "0秒");
}
