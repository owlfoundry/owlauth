import { Link } from "react-router";
import { Switch } from "../../../shared/ui";
import { read, write } from "../../api/client";
import type { Schema } from "../../api/client";
import { applicationPath, applicationsPath, projectParams, providerPath } from "../../api/paths";
import { cursorQuery, keys, usePages } from "../../api/queries";
import { useUnlocked } from "../../app/ControlSessionProvider";
import { projectUrl } from "../../app/routes";
import { CommandError, useCommand } from "../../components/Command";
import { LoadMore, Resource } from "../../components/Resources";
import { useControlT } from "../../i18n";

export function ProviderApplications({
  projectId,
  provider,
}: {
  readonly projectId: string;
  readonly provider: Schema<"Provider">;
}) {
  const t = useControlT();
  const applications = usePages(keys.resource(projectId, "applications"), (api, signal, cursor) =>
    read(
      api.GET(applicationsPath, {
        signal,
        params: { ...projectParams(projectId), query: cursorQuery(cursor) },
      }),
    ),
  );
  const assignments = usePages(
    keys.resource(projectId, "providers", provider.id, "applications"),
    (api, signal, cursor) =>
      read(
        api.GET(`${providerPath}/applications`, {
          signal,
          params: {
            path: { project_id: projectId, provider_id: provider.id },
            query: cursorQuery(cursor),
          },
        }),
      ),
  );
  const connected = new Set(assignments.items.map((assignment) => assignment.application_id));
  return (
    <section className="grid gap-2 rounded-md border border-owl-border p-3">
      <h3 className="font-semibold">{t("connectApplications")}</h3>
      <p className="text-sm text-owl-muted">{t("connectApplicationsHelp")}</p>
      <Resource request={applications}>
        <Resource request={assignments}>
          {applications.items.length === 0 ? (
            <Link
              className="text-sm font-medium text-owl-accent underline"
              to={`${projectUrl(projectId)}/applications`}
            >
              {t("createApplication")}
            </Link>
          ) : (
            <>
              <ul className="divide-y divide-owl-border">
                {applications.items.map((application) => (
                  <Assignment
                    key={application.id}
                    projectId={projectId}
                    application={application}
                    provider={provider}
                    connected={connected.has(application.id)}
                    known={connected.has(application.id) || !assignments.hasNextPage}
                  />
                ))}
              </ul>
              <LoadMore page={applications} />
              {assignments.hasNextPage && (
                <div>
                  <p className="text-xs text-owl-muted">{t("loadProviderAssignmentsHelp")}</p>
                  <LoadMore page={assignments} />
                </div>
              )}
            </>
          )}
        </Resource>
      </Resource>
    </section>
  );
}

function Assignment({
  projectId,
  application,
  provider,
  connected,
  known,
}: {
  readonly projectId: string;
  readonly application: Schema<"Application">;
  readonly provider: Schema<"Provider">;
  readonly connected: boolean;
  readonly known: boolean;
}) {
  const t = useControlT();
  const { api, queries } = useUnlocked();
  const command = useCommand();
  return (
    <li className="grid gap-1 py-2">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <span className="text-sm font-medium">{application.name}</span>
        {known ? (
          <Switch
            aria-label={t("providerApplicationSwitch", { application: application.name })}
            checked={connected}
            disabled={command.busy}
            onCheckedChange={(enabled) => {
              const params = {
                path: {
                  project_id: projectId,
                  application_id: application.id,
                  provider_id: provider.id,
                },
              };
              const route = `${applicationPath}/providers/{provider_id}` as const;
              void command.run(
                async () => {
                  await write(enabled ? api.PUT(route, { params }) : api.DELETE(route, { params }));
                  await queries.invalidateQueries({ queryKey: keys.project(projectId) });
                },
                enabled ? "providerAssigned" : "providerUnassigned",
              );
            }}
          >
            {t(connected ? "assigned" : "notAssigned")}
          </Switch>
        ) : (
          <span className="text-xs text-owl-muted">{t("assignmentNotLoaded")}</span>
        )}
      </div>
      <CommandError error={command.error} />
    </li>
  );
}
