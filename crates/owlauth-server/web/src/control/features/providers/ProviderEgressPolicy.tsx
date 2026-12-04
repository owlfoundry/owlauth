import { useControlT } from "../../i18n";
import { useState } from "react";

import {
  Button,
  Field,
  InlineAlert,
  Section,
  Select,
  StringListField,
  compactStringList,
} from "../../../shared/ui";
import { read, write } from "../../api/client";
import type { Schema } from "../../api/client";
import { projectParams, projectPath } from "../../api/paths";
import { keys, useRead } from "../../api/queries";
import { useUnlocked } from "../../app/ControlSessionProvider";
import { useUnsavedChanges } from "../../app/UnsavedChangesGuard";
import { CommandError, useCommand } from "../../components/Command";
import { Resource } from "../../components/Resources";

const path = `${projectPath}/provider-egress-policy` as const;
export function ProviderEgressPolicy({ projectId }: { readonly projectId: string }) {
  const query = useRead(keys.resource(projectId, "provider-egress"), (api, signal) =>
    read(api.GET(path, { signal, params: projectParams(projectId) })),
  );
  return (
    <Resource request={query}>
      {query.data && (
        <EgressEditor
          key={`${projectId}:${String(query.data.revision)}`}
          projectId={projectId}
          policy={query.data}
        />
      )}
    </Resource>
  );
}

function EgressEditor({
  projectId,
  policy,
}: {
  readonly projectId: string;
  readonly policy: Schema<"ProviderEgressPolicy">;
}) {
  const t = useControlT();
  const { api, queries } = useUnlocked();
  const [mode, setMode] = useState(policy.mode);
  const [origins, setOrigins] = useState(policy.allowed_origins);
  const [cidrs, setCidrs] = useState(policy.allowed_cidrs);
  const command = useCommand();
  const dirty =
    mode !== policy.mode || origins !== policy.allowed_origins || cidrs !== policy.allowed_cidrs;
  useUnsavedChanges(dirty);
  return (
    <Section title={t("providerEgressPolicy")} description={t("providerEgressHelp")}>
      <form
        className="grid max-w-xl gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          void command.run(async () => {
            await write(
              api.PUT(path, {
                params: projectParams(projectId),
                body: {
                  mode,
                  allowed_origins: mode === "allowlist" ? compactStringList(origins) : [],
                  allowed_cidrs: compactStringList(cidrs),
                  expected_revision: policy.revision,
                },
              }),
            );
            await queries.invalidateQueries({
              queryKey: keys.resource(projectId, "provider-egress"),
            });
          }, "providerEgressSaved");
        }}
      >
        <Field label={t("policyMode")}>
          {(field) => (
            <Select
              {...field}
              value={mode}
              options={[
                { value: "allow_all", label: t("allowAll") },
                { value: "allowlist", label: t("allowlist") },
              ]}
              onValueChange={(value) => {
                setMode(value === "allowlist" ? "allowlist" : "allow_all");
              }}
            />
          )}
        </Field>
        {mode === "allowlist" ? (
          <>
            <InlineAlert tone="warning">{t("egressTighteningWarning")}</InlineAlert>
            <p className="text-sm text-owl-muted">{t("egressProviderOrigins")}</p>
            <dl className="grid gap-2 text-sm">
              {[
                ["Google", "accounts.google.com", "oauth2.googleapis.com", "www.googleapis.com"],
                ["GitHub", "github.com", "api.github.com"],
              ].map(([brand, ...origins]) => (
                <div key={brand}>
                  <dt className="font-medium">{brand}</dt>
                  <dd className="flex flex-wrap gap-2">
                    {origins.map((host) => (
                      <code key={host}>{new URL(`https:${host}`).origin}</code>
                    ))}
                  </dd>
                </div>
              ))}
            </dl>
            <StringListField
              label={t("allowedOrigins")}
              itemLabel={t("origin")}
              value={origins}
              onChange={setOrigins}
            />
          </>
        ) : (
          <InlineAlert>{t("egressAllowlistHelp")}</InlineAlert>
        )}
        <StringListField
          label={t("allowedCidrs")}
          itemLabel={t("cidr")}
          value={cidrs}
          onChange={setCidrs}
        />
        <CommandError error={command.error} />
        <div>
          <Button variant="primary" type="submit" disabled={!dirty} busy={command.busy}>
            {t("saveEgressPolicy")}
          </Button>
        </div>
      </form>
    </Section>
  );
}
