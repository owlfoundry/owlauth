import { useLocale } from "./context";
import { en } from "./en";
import { translator } from "./messages";
import { zhCN } from "./zh-CN";

export { LocaleProvider, useDocumentTitle, useLocale } from "./context";
export type { Locale } from "./locale";
export type SharedMessageKey = keyof typeof en;

const catalogs = { en, "zh-CN": zhCN };

export function useSharedT() {
  return translator<SharedMessageKey>(catalogs[useLocale().locale]);
}
