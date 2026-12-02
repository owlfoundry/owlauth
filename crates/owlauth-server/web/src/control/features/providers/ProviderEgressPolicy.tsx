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
  const { api, queries } = useUnlocked();
  const [mode, setMode] = useState(policy.mode);
  const [origins, setOrigins] = useState(policy.allowed_origins);
  const [cidrs, setCidrs] = useState(policy.allowed_cidrs);
  const command = useCommand();
  const dirty =
    mode !== policy.mode || origins !== policy.allowed_origins || cidrs !== policy.allowed_cidrs;
  useUnsavedChanges(dirty);
  return (
    <Section
      title="Provider egress policy"
      description="Restrict which destinations the server can contact for provider operations."
    >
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
          }, "Provider egress policy saved");
        }}
      >
        <Field label="Policy mode">
          {(field) => (
            <Select
              {...field}
              value={mode}
              onChange={(event) => {
                setMode(event.target.value === "allowlist" ? "allowlist" : "allow_all");
              }}
            >
              <option value="allow_all">Allow all</option>
              <option value="allowlist">Allowlist</option>
            </Select>
          )}
        </Field>
        {mode === "allowlist" ? (
          <>
            <InlineAlert tone="warning">
              Tightening this policy can immediately make existing providers unavailable.
            </InlineAlert>
            <StringListField
              label="Allowed origins"
              itemLabel="Origin"
              value={origins}
              onChange={setOrigins}
            />
          </>
        ) : (
          <InlineAlert>
            Allow all trusts provider destinations chosen by the deployment operator. Use an
            allowlist to restrict destinations to exact origins.
          </InlineAlert>
        )}
        <StringListField label="Allowed CIDRs" itemLabel="CIDR" value={cidrs} onChange={setCidrs} />
        <CommandError error={command.error} />
        <div>
          <Button variant="primary" type="submit" disabled={!dirty} busy={command.busy}>
            Save egress policy
          </Button>
        </div>
      </form>
    </Section>
  );
}
