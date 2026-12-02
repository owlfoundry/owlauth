import { useState } from "react";

import { Button, InlineAlert } from "../../shared/ui";
import type { MagicBootstrap } from "../bootstrap";
import { confirmEmailMagic, hasHttpStatus } from "../client";
import { HostedShell } from "../components/HostedShell";
import { TerminalView } from "../components/TerminalView";
import { useSubmission } from "../submission";

export function EmailMagicFlow({ data }: { readonly data: MagicBootstrap }) {
  const { mutation, project_name, transferToken } = data;
  const submission = useSubmission();
  const [continuing, setContinuing] = useState(false);

  if (transferToken === null) {
    return (
      <TerminalView
        projectName={project_name}
        title="This email link is incomplete"
        message="Open the latest link from your email again. If it still doesn’t work, return to the original page and request a new link."
      />
    );
  }
  return (
    <HostedShell
      projectName={project_name}
      title={mutation ? "Confirm email verification" : "Confirm email sign-in"}
      subtitle={
        mutation
          ? "Confirm this email address for the identity request you started."
          : "Confirm that you want to use this email address to sign in."
      }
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
                await confirmEmailMagic(data, transferToken);
                setContinuing(true);
              },
              (cause) =>
                hasHttpStatus(cause, 401, 404, 410)
                  ? "This link is invalid or expired. Open the latest email or request a new link."
                  : "We couldn’t confirm this email link. Try reopening the latest link from your email.",
            );
          }}
        >
          {mutation ? "Confirm email address" : "Continue sign-in"}
        </Button>
      </div>
    </HostedShell>
  );
}
