import { ChevronRight } from "lucide-react";
import { useState } from "react";

import { ProviderIcon } from "../../shared/brand/ProviderIcon";
import { Button, CopyValue, PageHeader, Section, SpecList } from "../../shared/ui";
import { read, write } from "../api/client";
import type { Schema } from "../api/client";
import { projectParams, providerPath, providersPath } from "../api/paths";
import { cursorQuery, keys, usePages, useRead } from "../api/queries";
import { useUnlocked } from "../app/ControlSessionProvider";
import { useRouteId } from "../app/useRouteIds";
import { DecisionDialog } from "../components/Command";
import { LoadMore, NoRows, Resource, ResourceStatus } from "../components/Resources";
import { ProviderEditor, ReplaceProviderSecret } from "../features/providers/ProviderEditor";
import { ProviderEgressPolicy } from "../features/providers/ProviderEgressPolicy";

export function ProvidersPage() {
  const projectId = useRouteId("projectId");
  const key = keys.resource(projectId, "providers");
  const list = usePages(key, (api, signal, cursor) =>
    read(
      api.GET(providersPath, {
        signal,
        params: { ...projectParams(projectId), query: cursorQuery(cursor) },
      }),
    ),
  );
  const [create, setCreate] = useState(false);
  return (
    <>
      <PageHeader
        eyebrow="Authentication"
        title="Providers"
        description="Manage OpenID Connect and GitHub authentication providers."
        actions={
          <Button
            variant="primary"
            onClick={() => {
              setCreate(true);
            }}
          >
            Create Provider
          </Button>
        }
      />
      <Section title="Configured providers">
        <Resource request={list}>
          {list.items.length === 0 ? (
            <NoRows label="providers" />
          ) : (
            <div className="divide-y divide-owl-border overflow-hidden rounded-md border border-owl-border">
              {list.items.map((provider) => (
                <ProviderRow
                  key={provider.id}
                  projectId={projectId}
                  id={provider.id}
                  providerKey={provider.key}
                  name={provider.display_name}
                  kind={provider.kind}
                  status={provider.status}
                />
              ))}
            </div>
          )}
          <LoadMore page={list} />
        </Resource>
      </Section>
      <ProviderEgressPolicy projectId={projectId} />
      {create && (
        <ProviderEditor
          projectId={projectId}
          onClose={() => {
            setCreate(false);
          }}
        />
      )}
    </>
  );
}

function ProviderRow({
  projectId,
  id,
  providerKey,
  name,
  kind,
  status,
}: {
  readonly projectId: string;
  readonly id: string;
  readonly providerKey: string;
  readonly name: string;
  readonly kind: "github" | "oidc";
  readonly status: string;
}) {
  const { api, queries } = useUnlocked();
  const params = { path: { project_id: projectId, provider_id: id } };
  const [open, setOpen] = useState(false);
  const [decision, setDecision] = useState<{
    action: "edit" | "replace" | "delete";
    initial: Schema<"Provider">;
  } | null>(null);
  const query = useRead(
    keys.resource(projectId, "providers", id),
    (client, signal) => read(client.GET(providerPath, { params, signal })),
    open,
  );
  const close = () => {
    setDecision(null);
  };
  const data = query.data;
  return (
    <details
      className="group bg-owl-surface px-3 py-3 transition-colors open:bg-owl-surface"
      onToggle={(event) => {
        setOpen(event.currentTarget.open);
      }}
    >
      <summary className="flex cursor-pointer list-none items-center justify-between gap-3 rounded-sm py-1 [&::-webkit-details-marker]:hidden">
        <span className="inline-flex min-w-0 flex-wrap items-center gap-2.5">
          <ChevronRight
            size={16}
            aria-hidden="true"
            className="shrink-0 text-owl-subtle transition-transform group-open:rotate-90"
          />
          <ProviderIcon provider={kind} />
          <span className="font-medium text-owl-ink">{name}</span>
          <span className="font-mono text-xs text-owl-subtle">{providerKey}</span>
        </span>
        <ResourceStatus value={status} />
      </summary>
      {open && (
        <div className="mt-3 grid gap-3 pl-7">
          <Resource request={query}>
            {data && (
              <>
                <SpecList
                  rows={[
                    {
                      id: "callback",
                      term: "Callback URI",
                      value: (
                        <CopyValue value={data.callback_uri} label={`Copy ${name} callback URI`} />
                      ),
                    },
                    { id: "issuer", term: "Issuer", value: <CopyValue value={data.issuer} /> },
                    {
                      id: "client-id",
                      term: "Client ID",
                      value: <CopyValue value={data.client_id} />,
                    },
                    { id: "scopes", term: "Scopes", value: data.scopes.join(", ") || "—" },
                  ]}
                />
                <p className="text-sm text-owl-muted">
                  Register the exact callback URI in the provider’s OAuth client settings, then
                  assign this provider to each application that should offer it.
                </p>
                <div className="flex flex-wrap gap-2">
                  <Button
                    size="sm"
                    onClick={() => {
                      setDecision({ action: "edit", initial: data });
                    }}
                  >
                    Edit or preflight
                  </Button>
                  <Button
                    size="sm"
                    onClick={() => {
                      setDecision({ action: "replace", initial: data });
                    }}
                  >
                    Replace Secret
                  </Button>
                  <Button
                    size="sm"
                    variant="danger"
                    onClick={() => {
                      setDecision({ action: "delete", initial: data });
                    }}
                  >
                    Delete
                  </Button>
                </div>
                {decision?.action === "edit" && (
                  <ProviderEditor
                    projectId={projectId}
                    provider={decision.initial}
                    onClose={close}
                  />
                )}
                {decision?.action === "replace" && (
                  <ReplaceProviderSecret
                    projectId={projectId}
                    provider={decision.initial}
                    onClose={close}
                  />
                )}
                {decision?.action === "delete" && (
                  <DecisionDialog
                    decision={{
                      title: "Delete provider?",
                      label: "Delete provider",
                      destructive: true,
                      description: "Applications can no longer use this provider after deletion.",
                      action: async () => {
                        await write(
                          api.DELETE(providerPath, {
                            params,
                            body: { expected_revision: decision.initial.revision },
                          }),
                        );
                        await queries.invalidateQueries({ queryKey: keys.project(projectId) });
                      },
                    }}
                    onClose={close}
                  />
                )}
              </>
            )}
          </Resource>
        </div>
      )}
    </details>
  );
}
