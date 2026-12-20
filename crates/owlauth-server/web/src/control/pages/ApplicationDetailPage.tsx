import { CopyValue, PageHeader, Section, SpecList } from "../../shared/ui";
import { read } from "../api/client";
import { appParams, applicationPath } from "../api/paths";
import { keys, useProject, useRead } from "../api/queries";
import { useUnlocked } from "../app/ControlSessionProvider";
import { useRouteId } from "../app/useRouteIds";
import { DocsLink } from "../components/DocsLink";
import { Resource, ResourceStatus } from "../components/Resources";
import { useRouteTabs } from "../components/RouteTabs";
import { ApplicationAuthentication } from "../features/applications/ApplicationAuthentication";
import { ApplicationConfiguration } from "../features/applications/ApplicationConfiguration";
import { ApplicationSessions } from "../features/applications/ApplicationSessions";
import { WebhooksPanel } from "../features/webhooks/WebhooksPanel";
import { useControlT } from "../i18n";

const tabs = [
  { id: "configuration", label: "configuration" },
  { id: "authentication", label: "authentication" },
  { id: "sessions", label: "sessionPolicyTab" },
  { id: "webhooks", label: "webhooks" },
] as const;
export function ApplicationDetailPage() {
  const t = useControlT();
  const projectId = useRouteId("projectId");
  const applicationId = useRouteId("applicationId");
  const { system } = useUnlocked();
  const project = useProject(projectId);
  const app = useRead(keys.resource(projectId, "application", applicationId), (api, signal) =>
    read(api.GET(applicationPath, { params: appParams(projectId, applicationId), signal })),
  );
  const { active, bar } = useRouteTabs(
    tabs.filter(
      ({ id }) =>
        id === "configuration" ||
        id === "sessions" ||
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
            <Section title={t("quickIntegration")} description={t("quickIntegrationHelp")}>
              <Resource request={project}>
                {project.data && (
                  <SpecList
                    rows={[
                      {
                        id: "auth",
                        term: t("authBaseUrl"),
                        value: <CopyValue value={system.auth_url} label={t("authBaseUrl")} />,
                      },
                      {
                        id: "project",
                        term: t("projectPublicId"),
                        value: (
                          <CopyValue value={project.data.public_id} label={t("projectPublicId")} />
                        ),
                      },
                      {
                        id: "application",
                        term: t("applicationPublicId"),
                        value: (
                          <CopyValue value={app.data.public_id} label={t("applicationPublicId")} />
                        ),
                      },
                      ...(app.data.publishable_keys.length === 0
                        ? [
                            {
                              id: "no-key",
                              term: t("publishableKeys"),
                              value: t("noPublishableKeys"),
                            },
                          ]
                        : app.data.publishable_keys.map((key, index) => ({
                            id: key,
                            term: t("numberedKey", { number: String(index + 1) }),
                            value: (
                              <CopyValue
                                value={key}
                                label={t("copyPublishableKey", { number: String(index + 1) })}
                              />
                            ),
                          }))),
                    ]}
                  />
                )}
              </Resource>
              <div className="mt-3 flex flex-wrap gap-4">
                <DocsLink topic="sdks">{t("sdkDocs")}</DocsLink>
                <DocsLink topic="saas">{t("saasDocs")}</DocsLink>
              </div>
            </Section>
            {bar}
            {active === "configuration" && <ApplicationConfiguration application={app.data} />}
            {active === "authentication" && (
              <ApplicationAuthentication projectId={projectId} applicationId={applicationId} />
            )}
            {active === "sessions" && (
              <ApplicationSessions projectId={projectId} applicationId={applicationId} />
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
