import { LocaleProvider, useDocumentTitle } from "../shared/i18n";
import { useRuntimeT } from "./i18n";
import { defaultPresentation } from "./bootstrap";
import type { HostedPresentation, RuntimeBootstrap } from "./bootstrap";
import { resolveHostedLocale, rememberHostedLocale } from "./i18n/locale";
import { PresentationContext } from "./presentation";
import { TerminalView } from "./components/TerminalView";
import { BrowserLogoutFlow } from "./flows/BrowserLogoutFlow";
import { EmailMagicFlow } from "./flows/EmailMagicFlow";
import { IdentityMutationFlow } from "./flows/IdentityMutationFlow";
import { LoginFlow } from "./flows/LoginFlow";

function bootstrapPresentation(bootstrap: RuntimeBootstrap): HostedPresentation {
  if ("data" in bootstrap) return bootstrap.data.presentation;
  return bootstrap.flow === "error" ? bootstrap.presentation : defaultPresentation;
}

export function bootstrapLocale(bootstrap: RuntimeBootstrap) {
  const data = "data" in bootstrap ? bootstrap.data : undefined;
  return resolveHostedLocale(
    bootstrap.flow === "error" && bootstrap.code === "ended"
      ? bootstrap.ui_locale
      : data && "ui_locale" in data
        ? data.ui_locale
        : undefined,
    bootstrapPresentation(bootstrap).default_locale,
  );
}

export function App({ bootstrap }: { readonly bootstrap: RuntimeBootstrap }) {
  const presentation = bootstrapPresentation(bootstrap);
  const initial = bootstrapLocale(bootstrap);
  return (
    <LocaleProvider initial={initial} onChange={rememberHostedLocale}>
      <PresentationContext.Provider value={presentation}>
        <RuntimeFlow bootstrap={bootstrap} />
      </PresentationContext.Provider>
    </LocaleProvider>
  );
}

function RuntimeFlow({ bootstrap }: { readonly bootstrap: RuntimeBootstrap }) {
  const t = useRuntimeT();
  useDocumentTitle(t("documentTitle"));
  switch (bootstrap.flow) {
    case "interaction":
      return <LoginFlow data={bootstrap.data} />;
    case "browser-logout":
      return <BrowserLogoutFlow data={bootstrap.data} />;
    case "identity-mutation":
      return <IdentityMutationFlow data={bootstrap.data} />;
    case "email-magic":
    case "identity-mutation-magic":
      return <EmailMagicFlow data={bootstrap.data} />;
    case "error":
      if (bootstrap.code === "ended") {
        return <TerminalView title={t("signInEnded")} message={t("signInEndedHelp")} />;
      }
      return <TerminalView title={t("failedTitle")} message={t("failedHelp")} />;
    case "invalid":
      return <TerminalView title={t("failedTitle")} message={t("failedHelp")} />;
    case null:
      return <TerminalView title={t("hostedTitle")} message={t("hostedHelp")} />;
  }
}
