import type { RuntimeBootstrap } from "./bootstrap";
import { TerminalView } from "./components/TerminalView";
import { BrowserLogoutFlow } from "./flows/BrowserLogoutFlow";
import { EmailMagicFlow } from "./flows/EmailMagicFlow";
import { IdentityMutationFlow } from "./flows/IdentityMutationFlow";
import { LoginFlow } from "./flows/LoginFlow";

export function App({ bootstrap }: { readonly bootstrap: RuntimeBootstrap }) {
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
    case "invalid":
      return (
        <TerminalView
          title="This request couldn’t be opened"
          message="Return to the app or ask the person who sent this link for a new one."
        />
      );
    case null:
      return (
        <TerminalView
          title="Hosted authentication"
          message="Open a sign-in or verification link from your app to continue."
        />
      );
  }
}
