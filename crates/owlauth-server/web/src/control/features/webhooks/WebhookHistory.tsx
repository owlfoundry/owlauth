import { useControlT } from "../../i18n";
import { useState } from "react";

import {
  Button,
  CopyButton,
  CopyValue,
  DataTable,
  Section,
  SideSheet,
  SpecList,
  Timestamp,
} from "../../../shared/ui";
import { IdempotencyAttempt, read, write } from "../../api/client";
import type { Schema } from "../../api/client";
import { appParams, deliveriesPath, deliveryPath, eventPath, eventsPath } from "../../api/paths";
import { cursorQuery, keys, usePages, useRead } from "../../api/queries";
import { useUnlocked } from "../../app/ControlSessionProvider";
import { DecisionDialog } from "../../components/Command";
import { LoadMore, NoRows, Resource, ResourceStatus } from "../../components/Resources";
import type { WebhookScope } from "./WebhooksPanel";

export function WebhookEvents({ projectId, applicationId }: WebhookScope) {
  const t = useControlT();
  const params = appParams(projectId, applicationId);
  const key = keys.resource(projectId, "application", applicationId, "webhook-events");
  const list = usePages(key, (api, signal, cursor) =>
    read(api.GET(eventsPath, { signal, params: { ...params, query: cursorQuery(cursor) } })),
  );
  const [selected, setSelected] = useState<string | null>(null);
  const detail = useRead(
    [...key, selected ?? ""],
    (api, signal) =>
      read(
        api.GET(eventPath, {
          signal,
          params: { path: { ...params.path, event_id: selected ?? "" } },
        }),
      ),
    selected !== null,
  );
  return (
    <Section title={t("webhookEvents")} bordered={false}>
      <Resource request={list}>
        {list.items.length === 0 ? (
          <NoRows label={t("eventRows")} />
        ) : (
          <DataTable<Schema<"WebhookEvent">>
            label={t("webhookEvents")}
            rows={list.items}
            rowKey={(entry) => entry.id}
            columns={[
              {
                id: "type",
                header: t("eventType"),
                rowHeader: true,
                cell: (entry) => entry.event_type,
              },
              { id: "id", header: t("eventId"), cell: (entry) => <CopyValue value={entry.id} /> },
              {
                id: "created",
                header: t("created"),
                cell: (entry) => <Timestamp value={entry.created_at} />,
              },
              {
                id: "view",
                header: t("actions"),
                cell: (entry) => (
                  <Button
                    size="sm"
                    onClick={() => {
                      setSelected(entry.id);
                    }}
                  >
                    {t("inspectPayload")}
                  </Button>
                ),
              },
            ]}
          />
        )}
        <LoadMore page={list} />
      </Resource>
      {selected !== null && (
        <SideSheet
          open
          side="right"
          title={t("eventPayload")}
          onClose={() => {
            setSelected(null);
          }}
        >
          <Resource request={detail}>
            {detail.data && (
              <div className="grid gap-2">
                <CopyButton
                  size="sm"
                  label={t("copyEventPayload")}
                  value={JSON.stringify(detail.data.payload, null, 2)}
                />
                <pre className="overflow-auto whitespace-pre-wrap break-all rounded-md border border-owl-border bg-owl-sidebar p-4 font-mono text-xs">
                  {JSON.stringify(detail.data.payload, null, 2)}
                </pre>
              </div>
            )}
          </Resource>
        </SideSheet>
      )}
    </Section>
  );
}

export function WebhookDeliveries({
  projectId,
  applicationId,
  endpointId,
}: WebhookScope & { readonly endpointId: string }) {
  const t = useControlT();
  const { api, queries } = useUnlocked();
  const params = { path: { ...appParams(projectId, applicationId).path, endpoint_id: endpointId } };
  const key = keys.resource(projectId, "application", applicationId, "deliveries", endpointId);
  const list = usePages(
    key,
    (client, signal, cursor) =>
      read(
        client.GET(deliveriesPath, { signal, params: { ...params, query: cursorQuery(cursor) } }),
      ),
    true,
    true,
  );
  const [selected, setSelected] = useState<string | null>(null);
  const [replay, setReplay] = useState<{ id: string; attempt: IdempotencyAttempt } | null>(null);
  const detail = useRead(
    [...key, selected ?? ""],
    (client, signal) =>
      read(
        client.GET(deliveryPath, {
          signal,
          params: { path: { ...params.path, delivery_id: selected ?? "" } },
        }),
      ),
    selected !== null,
  );
  return (
    <Section title={t("webhookDeliveries")} bordered={false} description={t("replayHelp")}>
      <Resource request={list}>
        {list.items.length === 0 ? (
          <NoRows label={t("deliveryRows")} />
        ) : (
          <DataTable<Schema<"WebhookDelivery">>
            label={t("webhookDeliveries")}
            rows={list.items}
            rowKey={(entry) => entry.id}
            columns={[
              {
                id: "id",
                header: t("delivery"),
                rowHeader: true,
                cell: (entry) => (
                  <Button
                    variant="quiet"
                    size="sm"
                    className="-ml-2.5 max-w-56 font-mono text-xs"
                    title={entry.id}
                    onClick={() => {
                      setSelected(entry.id);
                    }}
                  >
                    <span className="truncate">{entry.id}</span>
                  </Button>
                ),
              },
              {
                id: "status",
                header: t("status"),
                cell: (entry) => <ResourceStatus value={entry.status} />,
              },
              { id: "attempts", header: t("attempts"), cell: (entry) => entry.attempts },
              {
                id: "next",
                header: t("nextAttempt"),
                cell: (entry) => <Timestamp value={entry.next_attempt_at} />,
              },
              {
                id: "replay",
                header: t("actions"),
                cell: (entry) => (
                  <Button
                    size="sm"
                    onClick={() => {
                      setReplay({ id: entry.id, attempt: new IdempotencyAttempt() });
                    }}
                  >
                    {t("replay")}
                  </Button>
                ),
              },
            ]}
          />
        )}
        <LoadMore page={list} />
      </Resource>
      {selected !== null && (
        <SideSheet
          open
          side="right"
          title={t("deliveryDetails")}
          onClose={() => {
            setSelected(null);
          }}
        >
          <Resource request={detail}>
            {detail.data && (
              <SpecList
                rows={[
                  { id: "id", term: t("deliveryId"), value: <CopyValue value={detail.data.id} /> },
                  {
                    id: "event",
                    term: t("eventId"),
                    value: <CopyValue value={detail.data.event_id} />,
                  },
                  {
                    id: "status",
                    term: t("status"),
                    value: <ResourceStatus value={detail.data.status} />,
                  },
                  {
                    id: "http",
                    term: t("lastHttpStatus"),
                    value: detail.data.last_http_status ?? "—",
                  },
                  {
                    id: "replay",
                    term: t("replayOf"),
                    value: detail.data.replay_of ? (
                      <CopyValue value={detail.data.replay_of} />
                    ) : (
                      "—"
                    ),
                  },
                ]}
              />
            )}
          </Resource>
        </SideSheet>
      )}
      {replay && (
        <DecisionDialog
          decision={{
            title: "replayDeliveryQuestion",
            label: "replayDelivery",
            action: async () => {
              await write(
                api.POST(`${deliveryPath}/replay`, {
                  params: { path: { ...params.path, delivery_id: replay.id } },
                  headers: replay.attempt.headers,
                }),
              );
              await queries.invalidateQueries({ queryKey: key });
            },
          }}
          onClose={() => {
            setReplay(null);
          }}
        />
      )}
    </Section>
  );
}
