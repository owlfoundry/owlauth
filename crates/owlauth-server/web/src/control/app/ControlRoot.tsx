import type { ReactNode } from "react";

import { LocaleProvider, useDocumentTitle } from "../../shared/i18n";
import { useControlT } from "../i18n";

function ControlTitle() {
  const t = useControlT();
  useDocumentTitle(t("documentTitle"));
  return null;
}

export function ControlRoot({ children }: { readonly children: ReactNode }) {
  return (
    <LocaleProvider>
      <ControlTitle />
      {children}
    </LocaleProvider>
  );
}
