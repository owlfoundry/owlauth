import type { Locale } from "../../shared/i18n/locale";
import { en } from "./en";
import { zhCN } from "./zh-CN";
import { copy as zhtw } from "./zh-TW";
import { copy as ja } from "./ja";
import { copy as ko } from "./ko";
import { copy as es } from "./es";
import { copy as ptbr } from "./pt-BR";
import { copy as fr } from "./fr";
import { copy as de } from "./de";
import { copy as ar } from "./ar";

export const catalogs = {
  en,
  "zh-CN": zhCN,
  "zh-TW": zhtw,
  ja: ja,
  ko: ko,
  es: es,
  "pt-BR": ptbr,
  fr: fr,
  de: de,
  ar: ar,
} satisfies Record<Locale, Readonly<Record<keyof typeof en, string>>>;
