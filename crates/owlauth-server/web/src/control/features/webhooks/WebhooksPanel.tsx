import { useState } from "react";

import { Button, CopyValue, DataTable, Section, Timestamp } from "../../../shared/ui";
import { OneTimeAttempt, read } from "../../api/client";
import type { Schema } from "../../api/client";
import { appParams, endpointsPath } from "../../api/paths";
import { cursorQuery, keys, usePages } from "../../api/queries";
import { LoadMore, NoRows, Resource, ResourceStatus } from "../../components/Resources";
import { useSecretReveal } from "../../components/SecretRevealDialog";
import { EndpointEditor, WebhookEndpointDetail } from "./WebhookEndpointDetail";
import { WebhookEvents } from "./WebhookHistory";

export interface WebhookScope {
  readonly projectId: string;
  readonly applicationId: string;
}
export function WebhooksPanel(scope: WebhookScope) {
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
        title: "Store the webhook signing secret",
        acknowledgement: "I have stored this signing secret securely",
        label: "Webhook secret",
        description:
          "This secret is shown once. Store it securely and configure your receiver to verify webhook signatures.",
      },
      secret,
    );
  }
  return (
    <div className="grid gap-6">
      <Section
        title="Webhook endpoints"
        description="Deliver application user projection events to HTTPS destinations."
        actions={
          <Button
            variant="primary"
            onClick={() => {
              setActiveId(null);
              setCreate(true);
            }}
          >
            Create endpoint
          </Button>
        }
      >
        <Resource request={list}>
          {list.items.length === 0 ? (
            <NoRows label="webhook endpoints" />
          ) : (
            <DataTable<Schema<"WebhookEndpoint">>
              label="Webhook endpoints"
              rows={list.items}
              rowKey={(entry) => entry.id}
              columns={[
                {
                  id: "destination",
                  header: "Destination",
                  rowHeader: true,
                  cell: (entry) => (
                    <CopyValue value={entry.url} label={`Copy endpoint ${entry.id}`} />
                  ),
                },
                {
                  id: "status",
                  header: "Status",
                  cell: (entry) => <ResourceStatus value={entry.status} />,
                },
                {
                  id: "test",
                  header: "Last test",
                  cell: (entry) => <Timestamp value={entry.last_test_at} />,
                },
                {
                  id: "edit",
                  header: "Actions",
                  cell: (entry) => (
                    <Button
                      size="sm"
                      aria-label={`Manage ${entry.url}`}
                      onClick={() => {
                        setActiveId(entry.id);
                      }}
                    >
                      Manage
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
          onDeleted={() => {
            setActiveId(null);
          }}
        />
      )}
      <WebhookEvents {...scope} />
      {create && (
        <EndpointEditor
          attempt={creationAttempt}
          {...scope}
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
