import { Link } from "react-router";

import { CopyValue, MetricCard, PageHeader, Section, SpecList, Timestamp } from "../../shared/ui";
import { read } from "../api/client";
import { projectParams, projectPath } from "../api/paths";
import { keys, useRead } from "../api/queries";
import { useUnlocked } from "../app/ControlSessionProvider";
import { projectUrl } from "../app/routes";
import { useRouteId } from "../app/useRouteIds";
import { Resource, ResourceStatus } from "../components/Resources";

export function ProjectOverviewPage() {
  const id = useRouteId("projectId");
  const { system } = useUnlocked();
  const overview = useRead(keys.resource(id, "overview"), (api, signal) =>
    read(api.GET(`${projectPath}/overview`, { signal, params: projectParams(id) })),
  );
  const data = overview.data;
  return (
    <>
      <PageHeader
        eyebrow="Project"
        title={data?.project.name ?? "Overview"}
        description="Project identity and resource inventory."
        status={data && <ResourceStatus value={data.project.status} />}
      />
      <Resource request={overview}>
        {data !== undefined && (
          <>
            <div className="grid gap-3 sm:grid-cols-3">
              {(
                [
                  ["Applications", "applications", "applications", data.application_count],
                  ["Providers", "providers", "authentication/providers", data.provider_count],
                  ["Users", "users", "users", data.user_count],
                ] as const
              ).map(([label, capability, path, count]) => (
                <MetricCard
                  key={path}
                  label={label}
                  value={count}
                  detail={
                    system.capabilities.includes(capability) && (
                      <Link className="text-owl-accent underline" to={`${projectUrl(id)}/${path}`}>
                        Manage {label.toLowerCase()}
                      </Link>
                    )
                  }
                />
              ))}
            </div>
            <Section title="Project identity">
              <SpecList
                rows={[
                  { id: "name", term: "Name", value: data.project.name },
                  {
                    id: "public",
                    term: "Public ID",
                    value: <CopyValue value={data.project.public_id} label="Copy public ID" />,
                  },
                  {
                    id: "internal",
                    term: "Internal UUID",
                    value: <CopyValue value={id} label="Copy internal ID" />,
                  },
                  {
                    id: "status",
                    term: "Status",
                    value: <ResourceStatus value={data.project.status} />,
                  },
                  { id: "owner", term: "Belongs to", value: data.project.belongs_to ?? "—" },
                  {
                    id: "created",
                    term: "Created",
                    value: <Timestamp value={data.project.created_at} />,
                  },
                  {
                    id: "updated",
                    term: "Updated",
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
