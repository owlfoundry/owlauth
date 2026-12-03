import { useState } from "react";

import { Button, InlineAlert, PageHeader, Section, Switch } from "../../shared/ui";
import { read, write } from "../api/client";
import type { Schema } from "../api/client";
import { projectParams, projectPath } from "../api/paths";
import { keys, useRead } from "../api/queries";
import { useUnlocked } from "../app/ControlSessionProvider";
import { useRouteId } from "../app/useRouteIds";
import { useUnsavedChanges } from "../app/UnsavedChangesGuard";
import { CommandError, useCommand } from "../components/Command";
import { Resource } from "../components/Resources";
import { SmtpConfigurationsPanel } from "../features/smtp/SmtpConfigurationsPanel";
import { SmtpReadiness } from "../features/smtp/SmtpReadiness";

const policyFields = [
  ["enabled", "Enable passwordless email"],
  ["otp_enabled", "Allow one-time codes"],
  ["magic_link_enabled", "Allow magic links"],
] as const;

export function EmailPage() {
  const projectId = useRouteId("projectId");
  const { system } = useUnlocked();
  const policy = useRead(keys.resource(projectId, "email-policy"), (api, signal) =>
    read(api.GET(`${projectPath}/email-policy`, { params: projectParams(projectId), signal })),
  );
  return (
    <>
      <PageHeader
        eyebrow="Authentication"
        title="Passwordless Email"
        description="Select allowed email methods and the SMTP sender for this project."
      />
      <Resource request={policy}>
        {policy.data && (
          <PolicyEditor
            key={`${projectId}:${String(policy.data.revision)}`}
            projectId={projectId}
            policy={policy.data}
          />
        )}
      </Resource>
      {system.capabilities.includes("smtp") && (
        <div id="project-smtp" className="grid scroll-mt-20 gap-6" tabIndex={-1}>
          <SmtpConfigurationsPanel key={projectId} projectId={projectId} />
        </div>
      )}
    </>
  );
}

function PolicyEditor({
  projectId,
  policy,
}: {
  readonly projectId: string;
  readonly policy: Schema<"EmailPolicy">;
}) {
  const { api, queries } = useUnlocked();
  const [values, setValues] = useState(policy);
  const command = useCommand();
  const missingMethod = values.enabled && !values.otp_enabled && !values.magic_link_enabled;
  const dirty = policyFields.some(([key]) => policy[key] !== values[key]);
  useUnsavedChanges(dirty);
  return (
    <Section
      title="Project email policy"
      description="An application must also have passwordless email assigned. Delivery requires a tested active SMTP configuration."
    >
      <form
        className="grid gap-3"
        onSubmit={(event) => {
          event.preventDefault();
          if (missingMethod) return;
          void command.run(async () => {
            await write(
              api.PUT(`${projectPath}/email-policy`, {
                params: projectParams(projectId),
                body: {
                  enabled: values.enabled,
                  otp_enabled: values.otp_enabled,
                  magic_link_enabled: values.magic_link_enabled,
                  expected_revision: policy.revision,
                },
              }),
            );
            await queries.invalidateQueries({ queryKey: keys.resource(projectId, "email-policy") });
          }, "Email policy saved");
        }}
      >
        {policyFields.map(([key, label]) => (
          <div key={key}>
            <Switch
              checked={values[key]}
              disabled={command.busy}
              onCheckedChange={(value) => {
                setValues((previous) => ({ ...previous, [key]: value }));
              }}
            >
              {label}
            </Switch>
          </div>
        ))}
        {missingMethod && (
          <InlineAlert tone="warning">
            Choose at least one verification method before saving.
          </InlineAlert>
        )}
        {values.enabled && <SmtpReadiness projectId={projectId} onEmailPage />}
        <CommandError error={command.error} />
        <div>
          <Button
            variant="primary"
            type="submit"
            disabled={!dirty || missingMethod}
            busy={command.busy}
          >
            Save email policy
          </Button>
        </div>
      </form>
    </Section>
  );
}
