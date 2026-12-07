import { createContext, useContext, useEffect, useLayoutEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";

import { applyDocumentLocale } from "./locale";
import type { Locale } from "./locale";

interface LocaleState {
  readonly locale: Locale;
  readonly setLocale: (locale: Locale) => void;
}
const LocaleContext = createContext<LocaleState>({ locale: "en", setLocale: () => undefined });

export function LocaleProvider({
  children,
  initial,
  onChange,
}: {
  readonly children: ReactNode;
  readonly initial: Locale;
  readonly onChange: (locale: Locale) => void;
}) {
  const [locale, updateLocale] = useState(initial);
  useLayoutEffect(() => {
    applyDocumentLocale(locale);
  }, [locale]);
  const value = useMemo<LocaleState>(
    () => ({
      locale,
      setLocale(next) {
        onChange(next);
        updateLocale(next);
      },
    }),
    [locale, onChange],
  );
  return <LocaleContext.Provider value={value}>{children}</LocaleContext.Provider>;
}

export function useLocale() {
  return useContext(LocaleContext);
}

export function useDocumentTitle(title: string) {
  useEffect(() => {
    document.title = title;
  }, [title]);
}
