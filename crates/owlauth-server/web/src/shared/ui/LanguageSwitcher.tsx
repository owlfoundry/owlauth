import { useLocale, useSharedT } from "../i18n";
import { localeNames, SUPPORTED_LOCALES } from "../i18n/locale";

export function LanguageSwitcher() {
  const { locale, setLocale } = useLocale();
  const t = useSharedT();
  return (
    <select
      aria-label={t("language")}
      className="min-h-8 min-w-0 max-w-full rounded-md border border-owl-border bg-owl-surface px-2.5 py-0.5 text-xs font-medium text-owl-muted transition-colors hover:border-owl-border-strong hover:text-owl-ink"
      value={locale}
      onChange={(event) => {
        const next = SUPPORTED_LOCALES.find((value) => value === event.currentTarget.value);
        if (next !== undefined) setLocale(next);
      }}
    >
      {SUPPORTED_LOCALES.map((value) => (
        <option key={value} value={value} lang={value} dir={value === "ar" ? "rtl" : "ltr"}>
          {localeNames[value]}
        </option>
      ))}
    </select>
  );
}
