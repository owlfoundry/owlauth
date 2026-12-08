import { useNameIsolation, useRuntimeT } from "../i18n";
import { useState } from "react";

import { Button, InlineAlert } from "../../shared/ui";
import type { BrowserLogoutBootstrap } from "../bootstrap";
import { checkedReply, navigateToReply, runtimeClient } from "../client";
import { HostedShell } from "../components/HostedShell";
import { TerminalView } from "../components/TerminalView";
import { hasHttpStatus, runtimeErrorKey } from "../errors";
import { useSharedT } from "../../shared/i18n";
import { useSubmission } from "../submission";

export function BrowserLogoutFlow({ data }: { readonly data: BrowserLogoutBootstrap }) {
  const t = useRuntimeT();
  const isolate = useNameIsolation();
  const shared = useSharedT();
  const { csrf, project_name, project_public_id, preparation_id } = data;
  const [state, setState] = useState<"ready" | "expired" | "cancelled" | "continuing">("ready");
  const submission = useSubmission();
  const busy = submission.pending !== null;

  if (state === "expired") {
    return (
      <TerminalView
        projectName={project_name}
        tone="danger"
        title={t("logoutExpiredTitle")}
        message={t("logoutExpiredHelp")}
      />
    );
  }
  if (state === "cancelled") {
    return (
      <TerminalView
        projectName={project_name}
        title={t("logoutCancelled")}
        message={t("logoutCancelledHelp")}
      />
    );
  }
  if (state === "continuing")
    return (
      <TerminalView
        projectName={project_name}
        title={t("logoutContinuing")}
        message={t("logoutContinuingHelp")}
      />
    );
  return (
    <HostedShell
      projectName={project_name}
      title={t("signOutOf", { project: isolate(project_name) })}
      subtitle={t("logoutDescription")}
    >
      <div className="grid gap-3">
        {submission.error !== null && <InlineAlert tone="danger">{submission.error}</InlineAlert>}
        <Button
          fullWidth
          variant="primary"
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
                  return "logoutExpiredError";
                }
                return runtimeErrorKey(cause, "confirmLogoutError");
              },
            );
          }}
        >
          {t("signOut")}
        </Button>
        <Button
          fullWidth
          variant="secondary"
          disabled={busy}
          onClick={() => {
            setState("cancelled");
          }}
        >
          {shared("cancel")}
        </Button>
      </div>
    </HostedShell>
  );
}
