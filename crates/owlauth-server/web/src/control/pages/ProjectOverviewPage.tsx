import { useControlT } from "../i18n";
import { ArrowRight } from "lucide-react";
import { Link } from "react-router";

import { CopyValue, MetricCard, PageHeader, Section, SpecList, Timestamp } from "../../shared/ui";
import { read } from "../api/client";
import { projectParams, projectPath } from "../api/paths";
import { keys, useRead } from "../api/queries";
import { useUnlocked } from "../app/ControlSessionProvider";
import { projectUrl } from "../app/routes";
import { useRouteId } from "../app/useRouteIds";
import { DocsLink } from "../components/DocsLink";
import { Resource, ResourceStatus } from "../components/Resources";

export function ProjectOverviewPage() {
  const t = useControlT();
  const id = useRouteId("projectId");
  const { system } = useUnlocked();
  const overview = useRead(keys.resource(id, "overview"), (api, signal) =>
    read(api.GET(`${projectPath}/overview`, { signal, params: projectParams(id) })),
  );
  const data = overview.data;
  return (
    <>
      <PageHeader
        eyebrow={t("project")}
        title={data?.project.name ?? t("overview")}
        description={t("projectOverviewHelp")}
        status={data && <ResourceStatus value={data.project.status} />}
      />
      <Resource request={overview}>
        {data !== undefined && (
          <>
            {data.project.status === "active" &&
              !(
                data.redirect_configured &&
                data.login_configured &&
                data.integration_keys_available
              ) && (
                <Section title={t("projectQuickstart")} description={t("projectQuickstartHelp")}>
                  <ol className="grid gap-3">
                    {(
                      [
                        [data.redirect_configured, "quickstartRedirect", "applications"],
                        [data.login_configured, "quickstartLogin", "authentication/providers"],
                        [data.integration_keys_available, "quickstartKeys", "applications"],
                      ] as const
                    ).map(([done, label, path], index) => (
                      <li className="flex flex-wrap items-center gap-2 text-sm" key={label}>
                        <span className="text-xs font-medium text-owl-muted">
                          {index + 1}. {t(done ? "quickstartDone" : "quickstartPending")}
                        </span>
                        <Link
                          className="font-medium text-owl-accent underline"
                          to={`${projectUrl(id)}/${path}`}
                        >
                          {t(label)}
                        </Link>
                        {index === 1 && (
                          <Link
                            className="text-owl-accent underline"
                            to={`${projectUrl(id)}/authentication/email`}
                          >
                            {t("passwordlessEmail")}
                          </Link>
                        )}
                        {index === 2 && (
                          <Link
                            className="text-owl-accent underline"
                            to={`${projectUrl(id)}/security/server-keys`}
                          >
                            {t("serverKeys")}
                          </Link>
                        )}
                      </li>
                    ))}
                  </ol>
                  <div className="mt-3">
                    <DocsLink topic="saas">{t("saasDocs")}</DocsLink>
                  </div>
                </Section>
              )}
            <div className="grid gap-3 sm:grid-cols-3">
              {(
                [
                  [
                    "applications",
                    "applications",
                    "applications",
                    data.application_count,
                    "manageApplications",
                  ],
                  [
                    "providers",
                    "providers",
                    "authentication/providers",
                    data.provider_count,
                    "manageProviders",
                  ],
                  ["users", "users", "users", data.user_count, "manageUsers"],
                ] as const
              ).map(([label, capability, path, count, action]) => (
                <MetricCard
                  key={path}
                  label={t(label)}
                  value={count}
                  detail={
                    system.capabilities.includes(capability) && (
                      <Link
                        className="inline-flex items-center gap-1 font-medium text-owl-accent hover:underline"
                        to={`${projectUrl(id)}/${path}`}
                      >
                        {t(action)}
                        <ArrowRight size={13} aria-hidden="true" className="rtl:-scale-x-100" />
                      </Link>
                    )
                  }
                />
              ))}
            </div>
            <Section title={t("projectIdentity")}>
              <SpecList
                rows={[
                  { id: "name", term: t("name"), value: data.project.name },
                  {
                    id: "public",
                    term: t("publicId"),
                    value: <CopyValue value={data.project.public_id} label={t("copyPublicId")} />,
                  },
                  {
                    id: "internal",
                    term: t("internalUuid"),
                    value: <CopyValue value={id} label={t("copyInternalId")} />,
                  },
                  {
                    id: "status",
                    term: t("status"),
                    value: <ResourceStatus value={data.project.status} />,
                  },
                  { id: "owner", term: t("belongsTo"), value: data.project.belongs_to ?? "—" },
                  {
                    id: "created",
                    term: t("created"),
                    value: <Timestamp value={data.project.created_at} />,
                  },
                  {
                    id: "updated",
                    term: t("updated"),
                    value: <Timestamp value={data.project.updated_at} />,
                  },
                ]}
              />
            </Section>
          </>
        )}
      </Resource>
    </>
  );
}
