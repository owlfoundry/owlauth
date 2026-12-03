import { useLocale } from "../../shared/i18n";
import { translator } from "../../shared/i18n/messages";
import { en } from "./en";
import { zhCN } from "./zh-CN";

export type ControlMessageKey = keyof typeof en;
const catalogs = { en, "zh-CN": zhCN };

export type ControlT = ReturnType<typeof translator<ControlMessageKey>>;

export function useControlT(): ControlT {
  return translator<ControlMessageKey>(catalogs[useLocale().locale]);
}
