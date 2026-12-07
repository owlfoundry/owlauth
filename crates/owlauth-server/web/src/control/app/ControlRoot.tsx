import type { ReactNode } from "react";

import { LocaleProvider, useDocumentTitle } from "../../shared/i18n";
import type { Locale } from "../../shared/i18n";
import { useControlT } from "../i18n";
import { rememberConsoleLocale } from "../i18n/storage";

function ControlTitle() {
  const t = useControlT();
  useDocumentTitle(t("documentTitle"));
  return null;
}

export function ControlRoot({
  children,
  initialLocale,
}: {
  readonly children: ReactNode;
  readonly initialLocale: Locale;
}) {
  return (
    <LocaleProvider initial={initialLocale} onChange={rememberConsoleLocale}>
      <ControlTitle />
      {children}
    </LocaleProvider>
  );
}
