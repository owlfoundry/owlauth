import { Link } from "react-router";

import { Button, InlineAlert } from "../../../shared/ui";
import { cursorQuery, useRead } from "../../api/queries";
import { useUnlocked } from "../../app/ControlSessionProvider";
import { projectUrl } from "../../app/routes";
import { smtpApi, smtpKey } from "./smtpApi";

function useActiveSmtp(projectId: string | undefined, enabled: boolean) {
  return useRead(
    [...smtpKey(projectId), "active"],
    async (api, signal) => {
      const smtp = smtpApi(api, projectId);
      let cursor = "";
      do {
        const page = await smtp.list(signal, cursorQuery(cursor));
        if (page.items.some((entry) => entry.status === "active")) return true;
        cursor = page.next_cursor ?? "";
      } while (cursor !== "");
      return false;
    },
    enabled,
  );
}

export function SmtpReadiness({
  projectId,
  onEmailPage = false,
}: {
  readonly projectId: string;
  readonly onEmailPage?: boolean;
}) {
  const { system } = useUnlocked();
  const enabled = system.capabilities.includes("smtp");
  const project = useActiveSmtp(projectId, enabled);
  const deployment = useActiveSmtp(undefined, enabled);
  if (project.data !== false || deployment.data !== false || project.isError || deployment.isError)
    return null;
  return (
    <InlineAlert
      tone="warning"
      actions={
        <>
          {onEmailPage ? (
            <Button
              variant="quiet"
              size="sm"
              onClick={() => {
                document.getElementById("project-smtp")?.focus();
              }}
            >
              Project SMTP
            </Button>
          ) : (
            <Link
              className="font-semibold underline"
              to={`${projectUrl(projectId)}/authentication/email#project-smtp`}
            >
              Project SMTP
            </Link>
          )}
          <Link className="font-semibold underline" to="/smtp">
            Deployment SMTP
          </Link>
        </>
      }
    >
      Email is enabled, but no active SMTP configuration is available. Test and activate a sender to
      deliver verification emails.
    </InlineAlert>
  );
}
