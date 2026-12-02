import { useState } from "react";

import { Button, Field, Input, PageHeader, Section, formatDuration } from "../../shared/ui";
import { IdempotencyAttempt, read, write } from "../api/client";
import type { Schema } from "../api/client";
import { projectParams, projectPath } from "../api/paths";
import { keys, useProject, useRead } from "../api/queries";
import { useUnlocked } from "../app/ControlSessionProvider";
import { useRouteId } from "../app/useRouteIds";
import { useUnsavedChanges } from "../app/UnsavedChangesGuard";
import { CommandError, DecisionDialog, useCommand } from "../components/Command";
import type { Decision } from "../components/Command";
import { Resource, ResourceStatus } from "../components/Resources";

export function ProjectSettingsPage() {
  const id = useRouteId("projectId");
  const project = useProject(id);
  const policy = useRead(keys.resource(id, "policy"), (api, signal) =>
    read(api.GET(`${projectPath}/policy`, { signal, params: projectParams(id) })),
  );
  return (
    <>
      <PageHeader
        eyebrow="Project"
        title="Settings"
        description="Project metadata, session lifetimes, and lifecycle."
        status={project.data && <ResourceStatus value={project.data.status} />}
      />
      <Resource request={project}>
        {project.data && (
          <>
            <ProjectMetadata
              key={`${id}:${String(project.data.revision)}`}
              project={project.data}
            />
            <ProjectLifecycle project={project.data} />
          </>
        )}
      </Resource>
      <Resource request={policy}>
        {policy.data && (
          <PolicyForm key={`${id}:${String(policy.data.revision)}`} id={id} policy={policy.data} />
        )}
      </Resource>
    </>
  );
}

function ProjectMetadata({ project }: { readonly project: Schema<"Project"> }) {
  const { api, queries } = useUnlocked();
  const command = useCommand();
  const [name, setName] = useState(project.name);
  const [owner, setOwner] = useState(project.belongs_to ?? "");
  const dirty = name !== project.name || owner !== (project.belongs_to ?? "");
  useUnsavedChanges(dirty);
  return (
    <Section title="Project metadata">
      <form
        className="grid max-w-xl gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          void command.run(async () => {
            await write(
              api.PATCH(projectPath, {
                params: projectParams(project.id),
                body: {
                  name: name.trim(),
                  belongs_to: owner.trim() || null,
                  expected_revision: project.revision,
                },
              }),
            );
            await queries.invalidateQueries({ queryKey: keys.projects });
          }, "Project metadata saved");
        }}
      >
        <Field label="Name">
          {(field) => (
            <Input
              {...field}
              required
              value={name}
              onChange={(event) => {
                setName(event.target.value);
              }}
            />
          )}
        </Field>
        <Field label="Belongs to" optional>
          {(field) => (
            <Input
              {...field}
              value={owner}
              onChange={(event) => {
                setOwner(event.target.value);
              }}
            />
          )}
        </Field>
        <CommandError error={command.error} />
        <div>
          <Button
            variant="primary"
            type="submit"
            busy={command.busy}
            disabled={!dirty || !name.trim() || project.status === "deleting"}
          >
            Save metadata
          </Button>
        </div>
      </form>
    </Section>
  );
}

const ttlFields = [
  ["access_token_ttl_seconds", "Access token (seconds)"],
  ["application_session_ttl_seconds", "Application session (seconds)"],
  ["browser_session_ttl_seconds", "Browser session (seconds)"],
] as const;

function PolicyForm({
  id,
  policy,
}: {
  readonly id: string;
  readonly policy: Schema<"ProjectPolicy">;
}) {
  const { api, queries } = useUnlocked();
  const command = useCommand();
  const [values, setValues] = useState({
    access_token_ttl_seconds: String(policy.access_token_ttl_seconds),
    application_session_ttl_seconds: String(policy.application_session_ttl_seconds),
    browser_session_ttl_seconds: String(policy.browser_session_ttl_seconds),
  });
  const dirty = ttlFields.some(([key]) => values[key] !== String(policy[key]));
  useUnsavedChanges(dirty);
  return (
    <Section
      title="Session and token lifetime"
      description="Durations are stored in whole seconds."
    >
      <form
        className="grid max-w-xl gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          void command.run(async () => {
            await write(
              api.PUT(`${projectPath}/policy`, {
                params: projectParams(id),
                body: {
                  expected_revision: policy.revision,
                  access_token_ttl_seconds: Number(values.access_token_ttl_seconds),
                  application_session_ttl_seconds: Number(values.application_session_ttl_seconds),
                  browser_session_ttl_seconds: Number(values.browser_session_ttl_seconds),
                },
              }),
            );
            await queries.invalidateQueries({ queryKey: keys.resource(id, "policy") });
          }, "Lifetime policy saved");
        }}
      >
        {ttlFields.map(([key, label]) => (
          <Field key={key} label={label} description={formatDuration(Number(values[key]))}>
            {(field) => (
              <Input
                {...field}
                type="number"
                min={1}
                max={2_147_483_647}
                step={1}
                required
                value={values[key]}
                onChange={(event) => {
                  const value = event.target.value;
                  setValues((old) => ({ ...old, [key]: value }));
                }}
              />
            )}
          </Field>
        ))}
        <CommandError error={command.error} />
        <div>
          <Button type="submit" variant="primary" busy={command.busy} disabled={!dirty}>
            Save lifetime policy
          </Button>
        </div>
      </form>
    </Section>
  );
}

function ProjectLifecycle({ project }: { readonly project: Schema<"Project"> }) {
  const { api, queries } = useUnlocked();
  const [decision, setDecision] = useState<Decision | null>(null);
  const disabled = project.status === "disabled";
  const label = disabled ? "Enable Project" : "Disable Project";
  const params = projectParams(project.id);
  const body = { expected_revision: project.revision };
  return (
    <Section
      title="Danger zone"
      description="These actions affect all applications and identities in the project."
      bordered
    >
      {project.status !== "deleting" && (
        <div className="flex flex-wrap gap-3">
          <Button
            onClick={() => {
              setDecision({
                title: label,
                label,
                action: async () => {
                  await write(
                    api.POST(disabled ? `${projectPath}/enable` : `${projectPath}/disable`, {
                      params,
                      body,
                      headers: new IdempotencyAttempt().headers,
                    }),
                  );
                  await queries.invalidateQueries({ queryKey: keys.projects });
                },
              });
            }}
          >
            {label}
          </Button>
          <Button
            variant="danger"
            onClick={() => {
              setDecision({
                title: "Permanently delete project?",
                label: "Delete Project",
                description:
                  "Deletion cannot be undone. The project remains visible while deletion is in progress.",
                destructive: true,
                exact: project.name,
                action: async () => {
                  await write(api.DELETE(projectPath, { params, body }));
                  await queries.invalidateQueries({ queryKey: keys.projects });
                },
              });
            }}
          >
            Delete Project
          </Button>
        </div>
      )}
      {decision !== null && (
        <DecisionDialog
          decision={decision}
          onClose={() => {
            setDecision(null);
          }}
        />
      )}
    </Section>
  );
}
