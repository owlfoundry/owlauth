import { catalogs } from "./catalogs";
import { useLocale } from "./context";
import type { en } from "./en";
import { translator } from "./messages";

export { LocaleProvider, useDocumentTitle, useLocale } from "./context";
export type { Locale } from "./locale";
export type SharedMessageKey = keyof typeof en;

export function useSharedT() {
  return translator<SharedMessageKey>(catalogs[useLocale().locale]);
}
