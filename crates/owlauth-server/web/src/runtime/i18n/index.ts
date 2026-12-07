import { useLocale } from "../../shared/i18n";
import { translator } from "../../shared/i18n/messages";
import { catalogs } from "./catalogs";

export type RuntimeMessageKey = keyof typeof catalogs.en;

/** Keep application/provider names and opaque identifiers from reordering surrounding RTL copy. */
export function useNameIsolation() {
  const { locale } = useLocale();
  return (value: string) => (locale === "ar" ? `\u2068${value}\u2069` : value);
}

export function useRuntimeT() {
  return translator<RuntimeMessageKey>(catalogs[useLocale().locale]);
}
