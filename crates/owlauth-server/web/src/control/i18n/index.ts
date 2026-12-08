import { useLocale } from "../../shared/i18n";
import { translator } from "../../shared/i18n/messages";
import { en } from "./en";
import type { ControlMessageKey } from "./en";
import type { Locale } from "../../shared/i18n/locale";
import { zhCN } from "./zh-CN";

import { copy as zhTW } from "./zh-TW";
import { copy as ja } from "./ja";
import { copy as ko } from "./ko";
import { copy as es } from "./es";
import { copy as ptBR } from "./pt-BR";
import { copy as fr } from "./fr";
import { copy as de } from "./de";
import { copy as ar } from "./ar";

export type { ControlMessageKey } from "./en";
export const catalogs = {
  en,
  "zh-CN": zhCN,
  "zh-TW": zhTW,
  ja,
  ko,
  es,
  "pt-BR": ptBR,
  fr,
  de,
  ar,
} satisfies Record<Locale, Record<ControlMessageKey, string>>;

export type ControlT = ReturnType<typeof translator<ControlMessageKey>>;

export function useControlT(): ControlT {
  return translator<ControlMessageKey>(catalogs[useLocale().locale]);
}
