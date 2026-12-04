import { useControlT } from "../../i18n";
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
  const t = useControlT();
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
                const section = document.getElementById("project-smtp");
                section?.focus({ preventScroll: true });
                section?.scrollIntoView({
                  behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches
                    ? "instant"
                    : "smooth",
                });
              }}
            >
              {t("projectSmtp")}
            </Button>
          ) : (
            <Link
              className="font-semibold underline"
              to={`${projectUrl(projectId)}/authentication/email#project-smtp`}
            >
              {t("projectSmtp")}
            </Link>
          )}
          <Link className="font-semibold underline" to="/smtp">
            {t("deploymentSmtp")}
          </Link>
        </>
      }
    >
      {t("smtpNotReady")}
    </InlineAlert>
  );
}
