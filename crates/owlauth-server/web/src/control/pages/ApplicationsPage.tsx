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
        eyebrow="Project"
        title="Applications"
        description="Configure application origins, redirect destinations, and authentication."
        actions={
          <Button
            variant="primary"
            onClick={() => {
              setCreate(true);
            }}
          >
            Create Application
          </Button>
        }
      />
      <Resource request={apps}>
        {apps.items.length === 0 ? (
          <NoRows label="applications" />
        ) : (
          <DataTable<Schema<"Application">>
            label="Applications"
            rowKey={(app) => app.id}
            rows={apps.items}
            columns={[
              {
                id: "name",
                header: "Application",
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
                header: "Public ID",
                cell: (app) => (
                  <CopyValue
                    value={app.public_id}
                    displayValue={truncateId(app.public_id)}
                    label={`Copy public ID for ${app.name}`}
                  />
                ),
              },
              {
                id: "status",
                header: "Status",
                cell: (app) => <ResourceStatus value={app.status} />,
              },
              {
                id: "created",
                header: "Created",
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
  const { api, queries } = useUnlocked();
  const nav = useNavigate();
  const command = useCommand();
  const [config, setConfig] = useState(emptyConfiguration);
  return (
    <SideSheet
      title="Create Application"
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
          }, "Application created");
        }}
      >
        <Field label="Name">
          {(props) => <Input {...props} name="name" required maxLength={128} />}
        </Field>
        <ApplicationFields value={config} onChange={setConfig} disabled={command.busy} />
        <CommandError error={command.error} />
        <div className="flex justify-end gap-3">
          <Button disabled={command.busy} onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" variant="primary" busy={command.busy}>
            Create Application
          </Button>
        </div>
      </form>
    </SideSheet>
  );
}
