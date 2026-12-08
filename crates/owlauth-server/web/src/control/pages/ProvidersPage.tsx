import { useControlT } from "../i18n";
import { ChevronRight } from "lucide-react";
import { useState } from "react";

import { ProviderIcon, providerBrandIcon } from "../../shared/brand/ProviderIcon";
import { Button, CopyValue, PageHeader, Section, SideSheet, SpecList } from "../../shared/ui";
import { read, write } from "../api/client";
import type { Schema } from "../api/client";
import { projectParams, providerPath, providersPath } from "../api/paths";
import { cursorQuery, keys, usePages, useRead } from "../api/queries";
import { useUnlocked } from "../app/ControlSessionProvider";
import { useRouteId } from "../app/useRouteIds";
import { DecisionDialog } from "../components/Command";
import { LoadMore, NoRows, Resource, ResourceStatus } from "../components/Resources";
import { ProviderApplications } from "../features/providers/ProviderApplications";
import type { Preset } from "../features/providers/ProviderEditor";
import { ProviderEditor, ReplaceProviderSecret } from "../features/providers/ProviderEditor";
import { ProviderEgressPolicy } from "../features/providers/ProviderEgressPolicy";

export function ProvidersPage() {
  const t = useControlT();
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
  const [preset, setPreset] = useState<Preset | null>(null);
  const [saved, setSaved] = useState<Schema<"Provider"> | null>(null);
  return (
    <>
      <PageHeader
        eyebrow={t("authentication")}
        title={t("providers")}
        description={t("providersHelp")}
      />
      <Section title={t("chooseProvider")} bordered={false}>
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          {(
            [
              ["google", "Google", "googleCatalog"],
              ["github", "GitHub", "githubCatalog"],
              ["feishu", t("feishuLark"), "feishuCatalog"],
              ["oidc", t("customOidc"), "oidcCatalog"],
            ] as const
          ).map(([kind, name, description]) => (
            <button
              type="button"
              key={kind}
              aria-label={name}
              aria-describedby={`provider-${kind}-summary`}
              className="grid gap-2 rounded-lg border border-owl-border bg-owl-surface p-4 text-start hover:border-owl-accent"
              onClick={() => {
                setPreset(kind);
              }}
            >
              <ProviderIcon provider={kind} size={26} />
              <span className="font-semibold">{name}</span>
              <span id={`provider-${kind}-summary`} className="text-sm text-owl-muted">
                {t(description)}
              </span>
            </button>
          ))}
        </div>
      </Section>
      <Section title={t("configuredProviders")} bordered={false}>
        <Resource request={list}>
          {list.items.length === 0 ? (
            <NoRows label={t("providerRows")} />
          ) : (
            <div className="divide-y divide-owl-border overflow-hidden rounded-md border border-owl-border">
              {list.items.map((provider) => (
                <ProviderRow
                  key={provider.id}
                  projectId={projectId}
                  id={provider.id}
                  providerKey={provider.key}
                  name={provider.display_name}
                  kind={providerBrandIcon(provider.kind, provider.brand)}
                  status={provider.status}
                />
              ))}
            </div>
          )}
          <LoadMore page={list} />
        </Resource>
      </Section>
      <ProviderEgressPolicy projectId={projectId} />
      {preset !== null && (
        <ProviderEditor
          projectId={projectId}
          preset={preset}
          onClose={() => {
            setPreset(null);
          }}
          onCreated={(provider) => {
            setPreset(null);
            setSaved(provider);
          }}
        />
      )}
      {saved !== null && (
        <SideSheet
          open
          side="end"
          title={t("providerSaved")}
          onClose={() => {
            setSaved(null);
          }}
        >
          <ProviderApplications projectId={projectId} provider={saved} />
        </SideSheet>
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
  readonly kind: ReturnType<typeof providerBrandIcon>;
  readonly status: string;
}) {
  const t = useControlT();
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
            className="shrink-0 text-owl-subtle transition-transform group-open:rotate-90 rtl:-scale-x-100"
          />
          <ProviderIcon provider={kind} />
          <span className="font-medium text-owl-ink">{name}</span>
          <span className="font-mono text-xs text-owl-subtle">{providerKey}</span>
        </span>
        <ResourceStatus value={status} />
      </summary>
      {open && (
        <div className="mt-3 grid gap-3 ps-7">
          <Resource request={query}>
            {data && (
              <>
                <SpecList
                  rows={[
                    {
                      id: "callback",
                      term: t("callbackUri"),
                      value: (
                        <CopyValue
                          value={data.callback_uri}
                          label={t("copyCallbackUri", { provider: name })}
                        />
                      ),
                    },
                    { id: "issuer", term: t("issuer"), value: <CopyValue value={data.issuer} /> },
                    {
                      id: "client-id",
                      term: t(data.kind === "feishu" ? "feishuAppId" : "clientId"),
                      value: <CopyValue value={data.client_id} />,
                    },
                    { id: "scopes", term: t("scopes"), value: data.scopes.join(", ") || "—" },
                    ...(data.kind === "feishu"
                      ? [
                          {
                            id: "tenant",
                            term: t("expectedTenantKey"),
                            value: data.expected_tenant_key ? (
                              <CopyValue value={data.expected_tenant_key} />
                            ) : (
                              t("feishuAnyTenant")
                            ),
                          },
                        ]
                      : []),
                    ...(data.kind === "oidc" &&
                    data.pkce_metadata_policy === "operator_verified_s256"
                      ? [
                          {
                            id: "pkce-policy",
                            term: t("oidcPkcePolicy"),
                            value: t("oidcOperatorVerifiedS256"),
                          },
                        ]
                      : []),
                    ...(data.kind === "oidc" &&
                    data.token_endpoint_auth_method &&
                    data.token_endpoint_auth_method !== "auto"
                      ? [
                          {
                            id: "token-auth",
                            term: t("oidcTokenAuth"),
                            value: data.token_endpoint_auth_method,
                          },
                        ]
                      : []),
                  ]}
                />
                <p className="text-sm text-owl-muted">{t("callbackHelp")}</p>
                <ProviderApplications projectId={projectId} provider={data} />
                <div className="flex flex-wrap gap-2">
                  <Button
                    size="sm"
                    onClick={() => {
                      setDecision({ action: "edit", initial: data });
                    }}
                  >
                    {t("editOrPreflight")}
                  </Button>
                  <Button
                    size="sm"
                    onClick={() => {
                      setDecision({ action: "replace", initial: data });
                    }}
                  >
                    {t("replaceSecret")}
                  </Button>
                  <Button
                    size="sm"
                    variant="danger"
                    onClick={() => {
                      setDecision({ action: "delete", initial: data });
                    }}
                  >
                    {t("delete")}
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
                      title: "deleteProviderQuestion",
                      label: "deleteProvider",
                      destructive: true,
                      description: "deleteProviderHelp",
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
