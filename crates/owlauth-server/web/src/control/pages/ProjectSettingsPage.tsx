import { useControlT } from "../i18n";
import { useState } from "react";
import { useNavigate } from "react-router";

import { useLocale } from "../../shared/i18n";
import { formatDuration } from "../../shared/i18n/format";
import { Button, Field, Input, PageHeader, Section } from "../../shared/ui";
import { IdempotencyAttempt, read, write } from "../api/client";
import type { Schema } from "../api/client";
import { projectParams, projectPath } from "../api/paths";
import { keys, useProject, useRead } from "../api/queries";
import { useUnlocked } from "../app/ControlSessionProvider";
import { useRouteId } from "../app/useRouteIds";
import { useAfterDiscard, useUnsavedChanges } from "../app/UnsavedChangesGuard";
import { CommandError, DecisionDialog, useCommand } from "../components/Command";
import type { Decision } from "../components/Command";
import { ProjectPresentationSettings } from "./ProjectPresentationSettings";
import { Resource, ResourceStatus } from "../components/Resources";

export function ProjectSettingsPage() {
  const t = useControlT();
  const id = useRouteId("projectId");
  const project = useProject(id);
  const policy = useRead(keys.resource(id, "policy"), (api, signal) =>
    read(api.GET(`${projectPath}/policy`, { signal, params: projectParams(id) })),
  );
  return (
    <>
      <PageHeader
        eyebrow={t("project")}
        title={t("settings")}
        description={t("projectSettingsHelp")}
        status={project.data && <ResourceStatus value={project.data.status} />}
      />
      <Resource request={project}>
        {project.data && (
          <ProjectMetadata key={`${id}:${String(project.data.revision)}`} project={project.data} />
        )}
      </Resource>
      <Resource request={policy}>
        {policy.data && (
          <PolicyForm key={`${id}:${String(policy.data.revision)}`} id={id} policy={policy.data} />
        )}
      </Resource>
      <ProjectPresentationSettings id={id} />
      {project.data && project.data.status !== "deleting" && (
        <ProjectLifecycle project={project.data} />
      )}
    </>
  );
}

function ProjectMetadata({ project }: { readonly project: Schema<"Project"> }) {
  const t = useControlT();
  const { api, queries } = useUnlocked();
  const command = useCommand();
  const [name, setName] = useState(project.name);
  const [owner, setOwner] = useState(project.belongs_to ?? "");
  const dirty = name !== project.name || owner !== (project.belongs_to ?? "");
  useUnsavedChanges(dirty);
  return (
    <Section title={t("projectMetadata")}>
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
          }, "projectMetadataSaved");
        }}
      >
        <Field label={t("name")}>
          {(field) => (
            <Input
              {...field}
              required
              placeholder="Acme production"
              value={name}
              onChange={(event) => {
                setName(event.target.value);
              }}
            />
          )}
        </Field>
        <Field label={t("belongsTo")} description={t("projectOwnerHelp")} optional>
          {(field) => (
            <Input
              {...field}
              placeholder="acme"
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
            {t("saveMetadata")}
          </Button>
        </div>
      </form>
    </Section>
  );
}

const ttlFields = [
  ["access_token_ttl_seconds", "accessTokenSeconds", "accessTokenTtlHelp"],
  ["application_session_ttl_seconds", "applicationSessionSeconds", "applicationSessionTtlHelp"],
  ["browser_session_ttl_seconds", "browserSessionSeconds", "browserSessionTtlHelp"],
] as const;

function PolicyForm({
  id,
  policy,
}: {
  readonly id: string;
  readonly policy: Schema<"ProjectPolicy">;
}) {
  const t = useControlT();
  const { api, queries } = useUnlocked();
  const command = useCommand();
  const { locale } = useLocale();
  const [values, setValues] = useState({
    access_token_ttl_seconds: String(policy.access_token_ttl_seconds),
    application_session_ttl_seconds: String(policy.application_session_ttl_seconds),
    browser_session_ttl_seconds: String(policy.browser_session_ttl_seconds),
  });
  const dirty = ttlFields.some(([key]) => values[key] !== String(policy[key]));
  useUnsavedChanges(dirty);
  return (
    <Section title={t("sessionLifetime")} description={t("lifetimeHelp")}>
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
          }, "lifetimePolicySaved");
        }}
      >
        {ttlFields.map(([key, label, help]) => (
          <Field
            key={key}
            label={t(label)}
            description={
              <>
                {t(help)}{" "}
                <span className="font-mono">
                  {values[key] === "" ? "—" : formatDuration(Number(values[key]), locale)}
                </span>
              </>
            }
          >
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
            {t("saveLifetimePolicy")}
          </Button>
        </div>
      </form>
    </Section>
  );
}

function ProjectLifecycle({ project }: { readonly project: Schema<"Project"> }) {
  const navigate = useNavigate();
  const afterDiscard = useAfterDiscard();
  const t = useControlT();
  const { api, queries } = useUnlocked();
  const [decision, setDecision] = useState<Decision | null>(null);
  const disabled = project.status === "disabled";
  const label = disabled ? "enableProject" : "disableProject";
  const params = projectParams(project.id);
  const body = { expected_revision: project.revision };
  return (
    <Section title={t("dangerZone")} description={t("projectLifecycleHelp")} bordered tone="danger">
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
          {t(label)}
        </Button>
        <Button
          variant="danger"
          onClick={() => {
            setDecision({
              title: "deleteProjectQuestion",
              label: "deleteProject",
              description: "deleteProjectWarning",
              destructive: true,
              exact: project.name,
              action: async () => {
                await write(api.DELETE(projectPath, { params, body }));
                void queries.invalidateQueries({ queryKey: keys.projects });
                await afterDiscard(() => navigate("/", { replace: true }));
              },
            });
          }}
        >
          {t("deleteProject")}
        </Button>
      </div>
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
