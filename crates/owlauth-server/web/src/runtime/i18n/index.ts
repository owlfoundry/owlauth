import { useLocale } from "../../shared/i18n";
import { translator } from "../../shared/i18n/messages";
import { en } from "./en";
import { zhCN } from "./zh-CN";

export type RuntimeMessageKey = keyof typeof en;
const catalogs = { en, "zh-CN": zhCN };

export function useRuntimeT() {
  return translator<RuntimeMessageKey>(catalogs[useLocale().locale]);
}
