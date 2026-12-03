import { PageHeader } from "../../shared/ui";
import { read } from "../api/client";
import { appParams, applicationPath } from "../api/paths";
import { keys, useRead } from "../api/queries";
import { useUnlocked } from "../app/ControlSessionProvider";
import { useRouteId } from "../app/useRouteIds";
import { Resource, ResourceStatus } from "../components/Resources";
import { useRouteTabs } from "../components/RouteTabs";
import { ApplicationAuthentication } from "../features/applications/ApplicationAuthentication";
import { ApplicationConfiguration } from "../features/applications/ApplicationConfiguration";
import { WebhooksPanel } from "../features/webhooks/WebhooksPanel";
import { useControlT } from "../i18n";

const tabs = [
  { id: "configuration", label: "configuration" },
  { id: "authentication", label: "authentication" },
  { id: "webhooks", label: "webhooks" },
] as const;
export function ApplicationDetailPage() {
  const t = useControlT();
  const projectId = useRouteId("projectId");
  const applicationId = useRouteId("applicationId");
  const { system } = useUnlocked();
  const app = useRead(keys.resource(projectId, "application", applicationId), (api, signal) =>
    read(api.GET(applicationPath, { params: appParams(projectId, applicationId), signal })),
  );
  const { active, bar } = useRouteTabs(
    tabs.filter(
      ({ id }) =>
        id === "configuration" ||
        (id === "webhooks"
          ? system.capabilities.includes("webhooks")
          : system.capabilities.includes("providers") || system.capabilities.includes("email")),
    ),
    "configuration",
  );
  return (
    <>
      <PageHeader
        eyebrow={t("application")}
        title={app.data?.name ?? t("applicationDetails")}
        status={app.data && <ResourceStatus value={app.data.status} />}
      />
      <Resource request={app}>
        {app.data && (
          <>
            {bar}
            {active === "configuration" && <ApplicationConfiguration application={app.data} />}
            {active === "authentication" && (
              <ApplicationAuthentication projectId={projectId} applicationId={applicationId} />
            )}
            {active === "webhooks" && (
              <WebhooksPanel
                key={applicationId}
                projectId={projectId}
                applicationId={applicationId}
              />
            )}
          </>
        )}
      </Resource>
    </>
  );
}
