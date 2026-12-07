import { useRuntimeT } from "../i18n";
import { useState } from "react";
import { useLocale } from "../../shared/i18n";

import { Button, InlineAlert } from "../../shared/ui";
import type { MagicBootstrap } from "../bootstrap";
import { confirmEmailMagic } from "../client";
import { hasHttpStatus, runtimeErrorKey } from "../errors";
import { HostedShell } from "../components/HostedShell";
import { TerminalView } from "../components/TerminalView";
import { useSubmission } from "../submission";

export function EmailMagicFlow({ data }: { readonly data: MagicBootstrap }) {
  const t = useRuntimeT();
  const { locale } = useLocale();
  const { mutation, project_name, transferToken } = data;
  const submission = useSubmission();
  const [continuing, setContinuing] = useState(false);

  if (transferToken === null) {
    return (
      <TerminalView
        projectName={project_name}
        tone="danger"
        title={t("incompleteLink")}
        message={t("incompleteLinkHelp")}
      />
    );
  }
  return (
    <HostedShell
      projectName={project_name}
      title={mutation ? t("confirmEmailVerification") : t("confirmEmailSignIn")}
      subtitle={mutation ? t("confirmMutationHelp") : t("confirmSignInHelp")}
    >
      <div className="grid gap-3">
        {submission.error !== null && <InlineAlert tone="danger">{submission.error}</InlineAlert>}
        <Button
          variant="primary"
          fullWidth
          busy={submission.pending !== null || continuing}
          onClick={() => {
            submission.submit(
              "confirm",
              async () => {
                await confirmEmailMagic(data, transferToken, locale);
                setContinuing(true);
              },
              (cause) =>
                hasHttpStatus(cause, 401, 404, 410)
                  ? "linkExpired"
                  : runtimeErrorKey(cause, "confirmLinkError"),
            );
          }}
        >
          {mutation ? t("confirmAddress") : t("continueSignIn")}
        </Button>
      </div>
    </HostedShell>
  );
}
