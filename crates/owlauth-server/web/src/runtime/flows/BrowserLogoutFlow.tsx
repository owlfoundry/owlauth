import { useState } from "react";

import { Button, InlineAlert } from "../../shared/ui";
import type { BrowserLogoutBootstrap } from "../bootstrap";
import {
  checkedReply,
  hasHttpStatus,
  navigateToReply,
  requestMessage,
  runtimeClient,
} from "../client";
import { HostedShell } from "../components/HostedShell";
import { TerminalView } from "../components/TerminalView";
import { useSubmission } from "../submission";

export function BrowserLogoutFlow({ data }: { readonly data: BrowserLogoutBootstrap }) {
  const { csrf, project_name, project_public_id, preparation_id } = data;
  const [state, setState] = useState<"ready" | "expired" | "cancelled" | "continuing">("ready");
  const submission = useSubmission();
  const busy = submission.pending !== null || state === "continuing";

  if (state === "expired") {
    return (
      <TerminalView
        projectName={project_name}
        title="This sign-out request is no longer valid"
        message="Return to the app and start a new sign-out request."
      />
    );
  }
  if (state === "cancelled") {
    return (
      <TerminalView
        projectName={project_name}
        title="Sign-out cancelled"
        message="Your browser session wasn’t changed. You can close this page and return to the app."
      />
    );
  }
  return (
    <HostedShell
      projectName={project_name}
      title={`Sign out of ${project_name}`}
      subtitle="This ends your browser session for this project."
    >
      <div className="grid gap-3">
        {submission.error !== null && <InlineAlert tone="danger">{submission.error}</InlineAlert>}
        <Button
          fullWidth
          variant="danger"
          busy={busy}
          onClick={() => {
            submission.submit(
              "logout",
              async () => {
                const reply = checkedReply(
                  await runtimeClient().POST(
                    "/v1/projects/{project_public_id}/auth/browser-logout/{preparation}/confirm",
                    {
                      params: { path: { project_public_id, preparation: preparation_id } },
                      body: { csrf },
                    },
                  ),
                );
                navigateToReply(reply);
                setState("continuing");
              },
              (cause) => {
                if (hasHttpStatus(cause, 401, 404, 410)) {
                  setState("expired");
                  return "This sign-out request is no longer valid.";
                }
                return requestMessage(
                  cause,
                  "We couldn’t confirm sign-out. Try again or return to the app.",
                );
              },
            );
          }}
        >
          Sign out
        </Button>
        <Button
          fullWidth
          variant="secondary"
          disabled={busy}
          onClick={() => {
            setState("cancelled");
          }}
        >
          Cancel
        </Button>
      </div>
    </HostedShell>
  );
}
