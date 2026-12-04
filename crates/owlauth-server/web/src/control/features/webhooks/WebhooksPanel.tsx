import { useControlT } from "../../i18n";
import { useState } from "react";

import { Button, CopyValue, DataTable, Section, Timestamp } from "../../../shared/ui";
import { OneTimeAttempt, read } from "../../api/client";
import type { Schema } from "../../api/client";
import { appParams, endpointsPath } from "../../api/paths";
import { cursorQuery, keys, usePages } from "../../api/queries";
import { DocsLink } from "../../components/DocsLink";
import { LoadMore, NoRows, Resource, ResourceStatus } from "../../components/Resources";
import { useSecretReveal } from "../../components/SecretRevealDialog";
import { EndpointEditor, WebhookEndpointDetail } from "./WebhookEndpointDetail";
import { WebhookEvents } from "./WebhookHistory";

export interface WebhookScope {
  readonly projectId: string;
  readonly applicationId: string;
}
export function WebhooksPanel(scope: WebhookScope) {
  const t = useControlT();
  const { projectId, applicationId } = scope;
  const list = usePages(
    keys.resource(projectId, "application", applicationId, "webhook-endpoints"),
    (api, signal, cursor) =>
      read(
        api.GET(endpointsPath, {
          signal,
          params: { ...appParams(projectId, applicationId), query: cursorQuery(cursor) },
        }),
      ),
  );
  const [activeId, setActiveId] = useState<string | null>(null);
  const [create, setCreate] = useState(false);
  const reveal = useSecretReveal();
  const [attempts] = useState(() => new Map<string, OneTimeAttempt>());
  const [creationAttempt] = useState(() => new OneTimeAttempt());
  function showSecret(secret: string) {
    reveal.show(
      {
        title: "storeWebhookSecret",
        acknowledgement: "acknowledgeWebhookSecret",
        label: "webhookSecret",
        description: "webhookSecretHelp",
      },
      secret,
    );
  }
  return (
    <div className="grid gap-6">
      <Section
        title={t("webhookEndpoints")}
        bordered={false}
        description={
          <>
            {t("webhookEndpointsHelp")} <DocsLink topic="saas">{t("docs")}</DocsLink>
          </>
        }
        actions={
          list.items.length > 0 && (
            <Button
              variant="primary"
              onClick={() => {
                setActiveId(null);
                setCreate(true);
              }}
            >
              {t("createEndpoint")}
            </Button>
          )
        }
      >
        <Resource request={list}>
          {list.items.length === 0 ? (
            <NoRows
              label={t("webhookEndpointRows")}
              description={t("webhookEndpointsHelp")}
              actions={
                <Button
                  variant="primary"
                  onClick={() => {
                    setCreate(true);
                  }}
                >
                  {t("createEndpoint")}
                </Button>
              }
            />
          ) : (
            <DataTable<Schema<"WebhookEndpoint">>
              label={t("webhookEndpoints")}
              rows={list.items}
              rowKey={(entry) => entry.id}
              selectedKey={activeId}
              columns={[
                {
                  id: "destination",
                  header: t("destination"),
                  rowHeader: true,
                  cell: (entry) => (
                    <CopyValue
                      value={entry.url}
                      label={t("copyEndpoint", { endpointId: entry.id })}
                    />
                  ),
                },
                {
                  id: "status",
                  header: t("status"),
                  cell: (entry) => <ResourceStatus value={entry.status} />,
                },
                {
                  id: "test",
                  header: t("lastTest"),
                  cell: (entry) => <Timestamp value={entry.last_test_at} />,
                },
                {
                  id: "edit",
                  header: t("actions"),
                  cell: (entry) => (
                    <Button
                      size="sm"
                      aria-label={t("manageNamed", { name: entry.url })}
                      onClick={() => {
                        setActiveId(entry.id);
                      }}
                    >
                      {t("manage")}
                    </Button>
                  ),
                },
              ]}
            />
          )}
          <LoadMore page={list} />
        </Resource>
      </Section>
      {activeId !== null && (
        <WebhookEndpointDetail
          key={activeId}
          {...scope}
          endpointId={activeId}
          rotationAttempts={attempts}
          onSecret={showSecret}
          onClose={() => {
            setActiveId(null);
          }}
        />
      )}
      <WebhookEvents {...scope} />
      {create && (
        <EndpointEditor
          attempt={creationAttempt}
          {...scope}
          onCreated={setActiveId}
          onClose={() => {
            setCreate(false);
          }}
          onSecret={showSecret}
        />
      )}
      {reveal.dialog}
    </div>
  );
}
