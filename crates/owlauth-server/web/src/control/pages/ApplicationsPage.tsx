import { useControlT } from "../i18n";
import { formText } from "../components/formText";
import { useState } from "react";
import { Link, useNavigate } from "react-router";

import {
  Button,
  CopyValue,
  DataTable,
  Field,
  Input,
  PageHeader,
  SideSheet,
  Timestamp,
  compactStringList,
  truncateId,
} from "../../shared/ui";
import { IdempotencyAttempt, read } from "../api/client";
import type { Schema } from "../api/client";
import { applicationsPath, projectParams } from "../api/paths";
import { cursorQuery, keys, usePages } from "../api/queries";
import { useUnlocked } from "../app/ControlSessionProvider";
import { projectUrl } from "../app/routes";
import { useRouteId } from "../app/useRouteIds";
import { CommandError, useCommand } from "../components/Command";
import { LoadMore, NoRows, Resource, ResourceStatus } from "../components/Resources";
import {
  ApplicationFields,
  emptyConfiguration,
} from "../features/applications/ConfigurationFields";

export function ApplicationsPage() {
  const t = useControlT();
  const projectId = useRouteId("projectId");
  const apps = usePages(keys.resource(projectId, "applications"), (api, signal, cursor) =>
    read(
      api.GET(applicationsPath, {
        signal,
        params: { ...projectParams(projectId), query: cursorQuery(cursor) },
      }),
    ),
  );
  const [create, setCreate] = useState(false);
  return (
    <>
      <PageHeader
        eyebrow={t("project")}
        title={t("applications")}
        description={t("applicationsHelp")}
        actions={
          apps.items.length > 0 && (
            <Button
              variant="primary"
              onClick={() => {
                setCreate(true);
              }}
            >
              {t("createApplication")}
            </Button>
          )
        }
      />
      <Resource request={apps}>
        {apps.items.length === 0 ? (
          <NoRows
            label={t("applicationRows")}
            description={t("applicationsEmptyHelp")}
            actions={
              <Button
                variant="primary"
                onClick={() => {
                  setCreate(true);
                }}
              >
                {t("createApplication")}
              </Button>
            }
          />
        ) : (
          <DataTable<Schema<"Application">>
            label={t("applications")}
            rowKey={(app) => app.id}
            rows={apps.items}
            columns={[
              {
                id: "name",
                header: t("application"),
                rowHeader: true,
                cell: (app) => (
                  <Link
                    className="font-sans font-semibold text-owl-accent hover:underline"
                    to={`${projectUrl(projectId)}/applications/${encodeURIComponent(app.id)}`}
                  >
                    {app.name}
                  </Link>
                ),
              },
              {
                id: "public",
                header: t("publicId"),
                cell: (app) => (
                  <CopyValue
                    value={app.public_id}
                    displayValue={truncateId(app.public_id)}
                    label={t("copyNamedPublicId", { name: app.name })}
                  />
                ),
              },
              {
                id: "status",
                header: t("status"),
                cell: (app) => <ResourceStatus value={app.status} />,
              },
              {
                id: "created",
                header: t("created"),
                cell: (app) => <Timestamp value={app.created_at} />,
              },
            ]}
          />
        )}
        <LoadMore page={apps} />
      </Resource>
      {create && (
        <CreateApplication
          projectId={projectId}
          onClose={() => {
            setCreate(false);
          }}
        />
      )}
    </>
  );
}

function CreateApplication({
  projectId,
  onClose,
}: {
  readonly projectId: string;
  readonly onClose: () => void;
}) {
  const t = useControlT();
  const { api, queries } = useUnlocked();
  const nav = useNavigate();
  const command = useCommand();
  const [config, setConfig] = useState(emptyConfiguration);
  return (
    <SideSheet
      title={t("createApplication")}
      open
      side="right"
      onClose={() => {
        if (!command.busy) onClose();
      }}
    >
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          const name = formText(new FormData(event.currentTarget), "name").trim();
          if (name === "") return;
          void command.run(async () => {
            const app = await read(
              api.POST(applicationsPath, {
                params: projectParams(projectId),
                headers: new IdempotencyAttempt().headers,
                body: {
                  name,
                  allowed_origins: compactStringList(config.allowed_origins),
                  redirect_uris: compactStringList(config.redirect_uris),
                  projection_fields: config.projection_fields,
                },
              }),
            );
            await queries.invalidateQueries({ queryKey: keys.project(projectId) });
            onClose();
            await nav(`${projectUrl(projectId)}/applications/${encodeURIComponent(app.id)}`);
          }, "applicationCreated");
        }}
      >
        <Field label={t("name")}>
          {(props) => (
            <Input
              {...props}
              name="name"
              placeholder="Customer dashboard"
              required
              maxLength={128}
            />
          )}
        </Field>
        <ApplicationFields value={config} onChange={setConfig} disabled={command.busy} />
        <CommandError error={command.error} />
        <div className="flex justify-end gap-3">
          <Button disabled={command.busy} onClick={onClose}>
            {t("cancel")}
          </Button>
          <Button type="submit" variant="primary" busy={command.busy}>
            {t("createApplication")}
          </Button>
        </div>
      </form>
    </SideSheet>
  );
}
