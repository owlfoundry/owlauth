import { useControlT } from "../../i18n";
import { formText } from "../../components/formText";
import { useId, useState } from "react";
import { useLocale } from "../../../shared/i18n";
import { formatDuration } from "../../../shared/i18n/format";

import {
  Button,
  Checkbox,
  CopyValue,
  Field,
  Input,
  ModalDialog,
  Section,
  SideSheet,
  SpecList,
  Timestamp,
} from "../../../shared/ui";
import { IdempotencyAttempt, OneTimeAttempt, read, write } from "../../api/client";
import type { Schema } from "../../api/client";
import { appParams, endpointPath, endpointsPath } from "../../api/paths";
import { keys, useRead } from "../../api/queries";
import { useUnlocked } from "../../app/ControlSessionProvider";
import {
  CommandError,
  DecisionDialog,
  OneTimeCommandError,
  useCommand,
} from "../../components/Command";
import type { Decision } from "../../components/Command";
import { Resource, ResourceStatus } from "../../components/Resources";
import { WebhookDeliveries } from "./WebhookHistory";
import type { WebhookScope } from "./WebhooksPanel";

type Endpoint = Schema<"WebhookEndpoint">;
type DetailProps = WebhookScope & {
  readonly endpointId: string;
  readonly rotationAttempts: Map<string, OneTimeAttempt>;
  readonly onClose: () => void;
  readonly onSecret: (secret: string) => void;
};
export function WebhookEndpointDetail({
  endpointId,
  onClose,
  onSecret,
  rotationAttempts,
  ...scope
}: DetailProps) {
  const t = useControlT();
  const { api, queries } = useUnlocked();
  const { projectId, applicationId } = scope;
  const params = { path: { ...appParams(projectId, applicationId).path, endpoint_id: endpointId } };
  const key = keys.resource(projectId, "application", applicationId, "webhook-endpoints");
  const result = useRead([...key, endpointId], (client, signal) =>
    read(client.GET(endpointPath, { signal, params })),
  );
  const endpoint = result.data;
  const [edit, setEdit] = useState<Endpoint | null>(null);
  const [rotation, setRotation] = useState<{ endpoint: Endpoint; attempt: OneTimeAttempt } | null>(
    null,
  );
  const [decision, setDecision] = useState<Decision | null>(null);
  async function refresh() {
    await queries.invalidateQueries({
      queryKey: keys.resource(projectId, "application", applicationId),
    });
  }
  return (
    <Resource request={result}>
      {endpoint && (
        <>
          <Section
            title={t("selectedEndpoint")}
            bordered
            actions={
              <>
                <ResourceStatus value={endpoint.status} />
                <Button size="sm" variant="quiet" onClick={onClose}>
                  {t("close")}
                </Button>
              </>
            }
          >
            <SpecList
              rows={[
                {
                  id: "destination",
                  term: t("destination"),
                  value: <CopyValue value={endpoint.url} />,
                },
                { id: "events", term: t("events"), value: endpoint.event_types.join(", ") },
                {
                  id: "generation",
                  term: t("secretGeneration"),
                  value: endpoint.secret_generation,
                },
                {
                  id: "previous",
                  term: t("previousSecretExpires"),
                  value: <Timestamp value={endpoint.previous_secret_expires_at} />,
                },
              ]}
            />
            <div className="mt-4 flex flex-wrap gap-2">
              <Button
                onClick={() => {
                  setEdit(endpoint);
                }}
              >
                {t("editEndpoint")}
              </Button>
              <Button
                onClick={() => {
                  let attempt = rotationAttempts.get(endpointId);
                  if (attempt === undefined) {
                    attempt = new OneTimeAttempt();
                    rotationAttempts.set(endpointId, attempt);
                  }
                  setRotation({ endpoint, attempt });
                }}
              >
                {t("rotateSecret")}
              </Button>
              <Button
                onClick={() => {
                  const attempt = new IdempotencyAttempt();
                  setDecision({
                    title: "testWebhookQuestion",
                    label: "queueTestDelivery",
                    description: "testWebhookHelp",
                    action: async () => {
                      await write(
                        api.POST(`${endpointPath}/test`, {
                          params,
                          headers: attempt.headers,
                          body: { expected_revision: endpoint.revision },
                        }),
                      );
                      await refresh();
                    },
                  });
                }}
              >
                {t("testEndpoint")}
              </Button>
              <Button
                onClick={() => {
                  const active = endpoint.status === "active";
                  const label = active ? "disableEndpoint" : "activateEndpoint";
                  setDecision({
                    title: active ? "disableEndpointQuestion" : "activateEndpointQuestion",
                    label,
                    action: async () => {
                      await write(
                        api.POST(active ? `${endpointPath}/disable` : `${endpointPath}/activate`, {
                          params,
                          headers: new IdempotencyAttempt().headers,
                          body: { expected_revision: endpoint.revision },
                        }),
                      );
                      await refresh();
                    },
                  });
                }}
              >
                {endpoint.status === "active" ? t("disable") : t("activate")}
              </Button>
              <Button
                variant="danger"
                onClick={() => {
                  setDecision({
                    title: "deleteEndpointQuestion",
                    label: "deleteEndpoint",
                    destructive: true,
                    action: async () => {
                      await write(
                        api.DELETE(endpointPath, {
                          params,
                          body: { expected_revision: endpoint.revision },
                        }),
                      );
                      onClose();
                      await refresh();
                    },
                  });
                }}
              >
                {t("delete")}
              </Button>
            </div>
          </Section>
          <WebhookDeliveries {...scope} endpointId={endpointId} />
          {decision && (
            <DecisionDialog
              decision={decision}
              onClose={() => {
                setDecision(null);
              }}
            />
          )}
          {edit && (
            <EndpointEditor
              {...scope}
              endpoint={edit}
              onSecret={onSecret}
              onClose={() => {
                setEdit(null);
              }}
            />
          )}
          {rotation && (
            <RotateSecret
              {...scope}
              endpoint={rotation.endpoint}
              attempt={rotation.attempt}
              onSecret={onSecret}
              onClose={() => {
                setRotation(null);
              }}
            />
          )}
        </>
      )}
    </Resource>
  );
}

const eventTypes = [
  ["user.projection.created", "webhookCreatedHelp"],
  ["user.projection.updated", "webhookUpdatedHelp"],
  ["user.projection.disabled", "webhookDisabledHelp"],
] as const;
export function EndpointEditor({
  attempt,
  projectId,
  applicationId,
  endpoint,
  onSecret,
  onClose,
  onCreated,
}: WebhookScope & {
  readonly endpoint?: Endpoint;
  readonly onCreated?: (id: string) => void;
  readonly attempt?: OneTimeAttempt;
  readonly onSecret: (secret: string) => void;
  readonly onClose: () => void;
}) {
  const t = useControlT();
  const { api, queries } = useUnlocked();
  const eventId = useId();
  const [events, setEvents] = useState<readonly string[]>(
    endpoint?.event_types ?? eventTypes.map(([kind]) => kind),
  );
  const params = appParams(projectId, applicationId);
  const command = useCommand();
  return (
    <SideSheet
      open
      side="right"
      title={endpoint === undefined ? t("createWebhookEndpoint") : t("editWebhookEndpoint")}
      onClose={() => {
        if (!command.busy) onClose();
      }}
    >
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          const url = endpoint?.url ?? formText(new FormData(event.currentTarget), "url").trim();
          if (events.length === 0) return;
          void command.run(
            async () => {
              if (endpoint === undefined) {
                if (attempt === undefined) throw new Error("Missing create attempt");
                const body = { url, event_types: [...events].sort() };
                const { secret, endpoint: saved } = await attempt.run(body, (headers) =>
                  api.POST(endpointsPath, {
                    params,
                    headers,
                    body,
                  }),
                );
                onCreated?.(saved.id);
                onSecret(secret);
              } else {
                await write(
                  api.PATCH(endpointPath, {
                    params: { path: { ...params.path, endpoint_id: endpoint.id } },
                    body: { url, event_types: [...events], expected_revision: endpoint.revision },
                  }),
                );
              }
              onClose();
              await queries.invalidateQueries({
                queryKey: keys.resource(
                  projectId,
                  "application",
                  applicationId,
                  "webhook-endpoints",
                ),
              });
            },
            endpoint === undefined ? undefined : "webhookUpdated",
          );
        }}
      >
        <Field label={t("httpsDestination")} description={t("endpointDestinationHelp")}>
          {(field) => (
            <Input
              {...field}
              name="url"
              placeholder="https://api.example.com/webhooks/owlauth"
              type="url"
              required
              readOnly={endpoint !== undefined}
              defaultValue={endpoint?.url}
            />
          )}
        </Field>
        <fieldset className="grid gap-2">
          <legend className="mb-2 text-sm font-semibold">{t("subscribedEvents")}</legend>
          {eventTypes.map(([kind, help]) => (
            <label
              htmlFor={`${eventId}-${kind}`}
              className="flex items-start gap-2 text-sm"
              key={kind}
            >
              <Checkbox
                id={`${eventId}-${kind}`}
                checked={events.includes(kind)}
                onChange={(event) => {
                  setEvents(
                    event.target.checked
                      ? [...events, kind]
                      : events.filter((item) => item !== kind),
                  );
                }}
              />
              <span>
                <span className="block font-mono text-xs">{kind}</span>
                <span className="text-xs text-owl-muted">{t(help)}</span>
              </span>
            </label>
          ))}
        </fieldset>
        {events.length === 0 && <p className="text-sm text-owl-muted">{t("webhookSelectEvent")}</p>}
        {attempt === undefined ? (
          <CommandError error={command.error} />
        ) : (
          <OneTimeCommandError
            error={command.error}
            attempt={attempt}
            onReset={command.clearError}
          />
        )}
        <div className="flex justify-end gap-2">
          <Button disabled={command.busy} onClick={onClose}>
            {t("cancel")}
          </Button>
          <Button
            variant="primary"
            type="submit"
            busy={command.busy}
            disabled={events.length === 0}
          >
            {t("saveEndpoint")}
          </Button>
        </div>
      </form>
    </SideSheet>
  );
}

function RotateSecret({
  attempt,
  projectId,
  applicationId,
  endpoint,
  onSecret,
  onClose,
}: WebhookScope & {
  readonly endpoint: Endpoint;
  readonly attempt: OneTimeAttempt;
  readonly onSecret: (secret: string) => void;
  readonly onClose: () => void;
}) {
  const t = useControlT();
  const { api, queries } = useUnlocked();
  const command = useCommand();
  const { locale } = useLocale();
  const [overlapValue, setOverlapValue] = useState("3600");
  return (
    <ModalDialog
      open
      title={t("rotateWebhookSecret")}
      dismissible={!command.busy}
      onClose={onClose}
    >
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          const overlap = Number(new FormData(event.currentTarget).get("overlap"));
          void command.run(async () => {
            const body = { overlap_seconds: overlap, expected_revision: endpoint.revision };
            const { secret } = await attempt.run(body, (headers) =>
              api.POST(`${endpointPath}/secret-rotations`, {
                headers,
                params: {
                  path: { ...appParams(projectId, applicationId).path, endpoint_id: endpoint.id },
                },
                body,
              }),
            );
            onSecret(secret);
            onClose();
            await queries.invalidateQueries({
              queryKey: keys.resource(projectId, "application", applicationId, "webhook-endpoints"),
            });
          });
        }}
      >
        <Field
          label={t("webhookOverlap")}
          description={
            <>
              {t("webhookOverlapHelp")}{" "}
              <span className="font-mono">
                {overlapValue === "" ? "—" : formatDuration(Number(overlapValue), locale)}
              </span>
            </>
          }
        >
          {(field) => (
            <Input
              {...field}
              name="overlap"
              type="number"
              min={0}
              max={86_400}
              step={1}
              required
              value={overlapValue}
              onChange={(event) => {
                setOverlapValue(event.target.value);
              }}
            />
          )}
        </Field>
        <OneTimeCommandError error={command.error} attempt={attempt} onReset={command.clearError} />
        <div className="flex justify-end gap-2">
          <Button disabled={command.busy} onClick={onClose}>
            {t("cancel")}
          </Button>
          <Button variant="primary" type="submit" busy={command.busy}>
            {t("rotateSecret")}
          </Button>
        </div>
      </form>
    </ModalDialog>
  );
}
