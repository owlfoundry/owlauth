import { useState } from "react";
import { useNavigate } from "react-router";

import {
  Button,
  CopyValue,
  Field,
  Input,
  Section,
  SpecList,
  compactStringList,
} from "../../../shared/ui";
import { IdempotencyAttempt, read, write } from "../../api/client";
import type { Schema } from "../../api/client";
import { appParams, applicationPath } from "../../api/paths";
import { keys, useRead } from "../../api/queries";
import { useUnlocked } from "../../app/ControlSessionProvider";
import { projectUrl } from "../../app/routes";
import { useUnsavedChanges } from "../../app/UnsavedChangesGuard";
import { CommandError, DecisionDialog, useCommand } from "../../components/Command";
import type { Decision } from "../../components/Command";
import { Resource } from "../../components/Resources";
import { ApplicationFields } from "./ConfigurationFields";

export function ApplicationConfiguration({
  application,
}: {
  readonly application: Schema<"Application">;
}) {
  const { project_id: projectId, id } = application;
  const query = useRead(
    keys.resource(projectId, "application", id, "configuration"),
    (api, signal) =>
      read(
        api.GET(`${applicationPath}/configuration`, { signal, params: appParams(projectId, id) }),
      ),
  );
  return (
    <Resource request={query}>
      {query.data && (
        <ConfigurationForm
          key={`${id}:${String(query.data.revision)}`}
          application={application}
          initial={query.data}
        />
      )}
    </Resource>
  );
}

function ConfigurationForm({
  application,
  initial,
}: {
  readonly application: Schema<"Application">;
  readonly initial: Schema<"ApplicationConfiguration">;
}) {
  const { api, queries } = useUnlocked();
  const navigate = useNavigate();
  const { id, project_id: projectId } = application;
  const params = appParams(projectId, id);
  const [name, setName] = useState(application.name);
  const [config, setConfig] = useState(initial);
  const [decision, setDecision] = useState<Decision | null>(null);
  const metadata = useCommand();
  const settings = useCommand();
  const nameDirty = name !== application.name;
  const configDirty = JSON.stringify(config) !== JSON.stringify(initial);
  useUnsavedChanges(nameDirty || configDirty);
  const refresh = async () => {
    await queries.invalidateQueries({ queryKey: keys.project(projectId) });
  };
  return (
    <div className="grid gap-6">
      <Section title="Application metadata">
        <form
          className="grid max-w-xl gap-4"
          onSubmit={(event) => {
            event.preventDefault();
            void metadata.run(async () => {
              await write(
                api.PATCH(applicationPath, {
                  params,
                  body: { name: name.trim(), expected_revision: initial.revision },
                }),
              );
              await refresh();
            }, "Application renamed");
          }}
        >
          <Field label="Name">
            {(input) => (
              <Input
                {...input}
                required
                value={name}
                onChange={(event) => {
                  setName(event.target.value);
                }}
              />
            )}
          </Field>
          <CommandError error={metadata.error} />
          <div>
            <Button
              variant="primary"
              type="submit"
              disabled={!nameDirty || !name.trim()}
              busy={metadata.busy}
            >
              Save name
            </Button>
          </div>
        </form>
      </Section>
      <Section
        title="Publishable Keys"
        description="Publishable keys identify this application. They are not server credentials."
      >
        <SpecList
          rows={application.publishable_keys.map((key, index) => ({
            id: key,
            term: `Key ${String(index + 1)}`,
            value: <CopyValue value={key} label={`Copy publishable key ${String(index + 1)}`} />,
          }))}
        />
      </Section>
      <Section title="Application configuration">
        <form
          className="grid max-w-xl gap-4"
          onSubmit={(event) => {
            event.preventDefault();
            void settings.run(async () => {
              await write(
                api.PUT(`${applicationPath}/configuration`, {
                  params,
                  body: {
                    expected_revision: initial.revision,
                    allowed_origins: compactStringList(config.allowed_origins),
                    redirect_uris: compactStringList(config.redirect_uris),
                    projection_fields: config.projection_fields,
                  },
                }),
              );
              await refresh();
            }, "Application configuration saved");
          }}
        >
          <ApplicationFields
            value={config}
            onChange={(next) => {
              setConfig({ ...initial, ...next });
            }}
            disabled={metadata.busy || settings.busy}
          />
          <CommandError error={settings.error} />
          <div>
            <Button
              type="submit"
              variant="primary"
              disabled={!configDirty || metadata.busy}
              busy={settings.busy}
            >
              Save configuration
            </Button>
          </div>
        </form>
      </Section>
      <Section
        title="Danger zone"
        description="Disabling or deleting this application immediately affects its sign-in flows."
        bordered
        tone="danger"
      >
        <div className="flex flex-wrap gap-3">
          {application.status === "active" && (
            <Button
              disabled={nameDirty || configDirty}
              onClick={() => {
                setDecision({
                  title: "Disable application?",
                  label: "Disable Application",
                  action: async () => {
                    await write(
                      api.POST(`${applicationPath}/disable`, {
                        params,
                        headers: new IdempotencyAttempt().headers,
                        body: { expected_revision: initial.revision },
                      }),
                    );
                    await refresh();
                  },
                });
              }}
            >
              Disable Application
            </Button>
          )}
          <Button
            disabled={nameDirty || configDirty}
            variant="danger"
            onClick={() => {
              setDecision({
                title: "Delete application?",
                label: "Delete Application",
                destructive: true,
                action: async () => {
                  await write(
                    api.DELETE(applicationPath, {
                      params,
                      body: { expected_revision: initial.revision },
                    }),
                  );
                  await refresh();
                  await navigate(`${projectUrl(projectId)}/applications`);
                },
              });
            }}
          >
            Delete Application
          </Button>
        </div>
      </Section>
      {decision !== null && (
        <DecisionDialog
          decision={decision}
          onClose={() => {
            setDecision(null);
          }}
        />
      )}
    </div>
  );
}
