import { useLocale, useSharedT } from "../i18n";
import { SUPPORTED_LOCALES } from "../i18n/locale";

const labels = { en: "EN", "zh-CN": "中文" } as const;
const names = { en: "English", "zh-CN": "简体中文" } as const;

export function LanguageSwitcher() {
  const { locale, setLocale } = useLocale();
  const t = useSharedT();
  return (
    <div
      role="group"
      aria-label={t("language")}
      className="inline-flex shrink-0 items-center gap-0.5 rounded-md border border-owl-border bg-owl-sidebar p-0.5"
    >
      {SUPPORTED_LOCALES.map((option) => (
        <button
          key={option}
          type="button"
          lang={option}
          title={names[option]}
          aria-pressed={locale === option}
          className="min-h-7 cursor-pointer rounded-sm px-2 text-xs font-semibold whitespace-nowrap text-owl-muted transition-colors hover:text-owl-ink aria-pressed:bg-owl-surface aria-pressed:text-owl-accent aria-pressed:shadow-sm"
          onClick={() => {
            setLocale(option);
          }}
        >
          {labels[option]}
        </button>
      ))}
    </div>
  );
}
