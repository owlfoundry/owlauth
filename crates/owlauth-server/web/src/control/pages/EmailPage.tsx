import { useControlT } from "../i18n";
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
import { DocsLink } from "../components/DocsLink";
import { SmtpConfigurationsPanel } from "../features/smtp/SmtpConfigurationsPanel";
import { SmtpReadiness } from "../features/smtp/SmtpReadiness";

const policyFields = [
  ["enabled", "enablePasswordlessEmail"],
  ["otp_enabled", "allowOtp"],
  ["magic_link_enabled", "allowMagicLinks"],
] as const;

export function EmailPage() {
  const t = useControlT();
  const projectId = useRouteId("projectId");
  const { system } = useUnlocked();
  const policy = useRead(keys.resource(projectId, "email-policy"), (api, signal) =>
    read(api.GET(`${projectPath}/email-policy`, { params: projectParams(projectId), signal })),
  );
  return (
    <>
      <PageHeader
        eyebrow={t("authentication")}
        title={t("passwordlessEmail")}
        description={
          <>
            {t("emailPolicyIntro")} <DocsLink topic="web">{t("docs")}</DocsLink>
          </>
        }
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
        <div id="project-smtp" className="grid scroll-mt-20 gap-6 focus:outline-none" tabIndex={-1}>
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
  const t = useControlT();
  const { api, queries } = useUnlocked();
  const [values, setValues] = useState(policy);
  const command = useCommand();
  const missingMethod = values.enabled && !values.otp_enabled && !values.magic_link_enabled;
  const dirty = policyFields.some(([key]) => policy[key] !== values[key]);
  useUnsavedChanges(dirty);
  return (
    <Section title={t("projectEmailPolicy")} description={t("emailPolicyHelp")}>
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
          }, "emailPolicySaved");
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
              {t(label)}
            </Switch>
          </div>
        ))}
        {missingMethod && <InlineAlert tone="warning">{t("emailPolicyValidation")}</InlineAlert>}
        {values.enabled && <SmtpReadiness projectId={projectId} onEmailPage />}
        <CommandError error={command.error} />
        <div>
          <Button
            variant="primary"
            type="submit"
            disabled={!dirty || missingMethod}
            busy={command.busy}
          >
            {t("saveEmailPolicy")}
          </Button>
        </div>
      </form>
    </Section>
  );
}
