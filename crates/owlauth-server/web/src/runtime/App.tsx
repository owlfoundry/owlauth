import { LocaleProvider, useDocumentTitle } from "../shared/i18n";
import { useRuntimeT } from "./i18n";
import type { RuntimeBootstrap } from "./bootstrap";
import { TerminalView } from "./components/TerminalView";
import { BrowserLogoutFlow } from "./flows/BrowserLogoutFlow";
import { EmailMagicFlow } from "./flows/EmailMagicFlow";
import { IdentityMutationFlow } from "./flows/IdentityMutationFlow";
import { LoginFlow } from "./flows/LoginFlow";

export function App({ bootstrap }: { readonly bootstrap: RuntimeBootstrap }) {
  return (
    <LocaleProvider>
      <RuntimeFlow bootstrap={bootstrap} />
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
      return bootstrap.code === "unavailable" ? (
        <TerminalView tone="danger" title={t("unavailableTitle")} message={t("unavailableHelp")} />
      ) : (
        <TerminalView tone="danger" title={t("failedTitle")} message={t("failedHelp")} />
      );
    case "invalid":
      return <TerminalView tone="danger" title={t("invalidTitle")} message={t("invalidHelp")} />;
    case null:
      return <TerminalView title={t("hostedTitle")} message={t("hostedHelp")} />;
  }
}
