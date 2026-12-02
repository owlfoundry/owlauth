import { formText } from "../../components/formText";
import { useState } from "react";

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
  readonly onDeleted: () => void;
  readonly onSecret: (secret: string) => void;
};
export function WebhookEndpointDetail({
  endpointId,
  onDeleted,
  onSecret,
  rotationAttempts,
  ...scope
}: DetailProps) {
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
            title="Selected endpoint"
            bordered
            actions={<ResourceStatus value={endpoint.status} />}
          >
            <SpecList
              rows={[
                {
                  id: "destination",
                  term: "Destination",
                  value: <CopyValue value={endpoint.url} />,
                },
                { id: "events", term: "Events", value: endpoint.event_types.join(", ") },
                { id: "generation", term: "Secret generation", value: endpoint.secret_generation },
                {
                  id: "previous",
                  term: "Previous secret expires",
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
                Edit endpoint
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
                Rotate secret
              </Button>
              <Button
                onClick={() => {
                  const attempt = new IdempotencyAttempt();
                  setDecision({
                    title: "Send a test webhook?",
                    label: "Queue test delivery",
                    description: "This creates a delivery to the configured endpoint.",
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
                Test endpoint
              </Button>
              <Button
                onClick={() => {
                  const active = endpoint.status === "active";
                  const label = active ? "Disable endpoint" : "Activate endpoint";
                  setDecision({
                    title: `${label}?`,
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
                {endpoint.status === "active" ? "Disable" : "Activate"}
              </Button>
              <Button
                variant="danger"
                onClick={() => {
                  setDecision({
                    title: "Delete webhook endpoint?",
                    label: "Delete endpoint",
                    destructive: true,
                    action: async () => {
                      await write(
                        api.DELETE(endpointPath, {
                          params,
                          body: { expected_revision: endpoint.revision },
                        }),
                      );
                      onDeleted();
                      await refresh();
                    },
                  });
                }}
              >
                Delete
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
  "user.projection.created",
  "user.projection.updated",
  "user.projection.disabled",
] as const;
export function EndpointEditor({
  attempt,
  projectId,
  applicationId,
  endpoint,
  onSecret,
  onClose,
}: WebhookScope & {
  readonly endpoint?: Endpoint;
  readonly attempt?: OneTimeAttempt;
  readonly onSecret: (secret: string) => void;
  readonly onClose: () => void;
}) {
  const { api, queries } = useUnlocked();
  const [events, setEvents] = useState<readonly string[]>(endpoint?.event_types ?? eventTypes);
  const params = appParams(projectId, applicationId);
  const command = useCommand();
  return (
    <SideSheet
      open
      side="right"
      title={endpoint === undefined ? "Create webhook endpoint" : "Edit webhook endpoint"}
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
                const { secret } = await attempt.run(body, (headers) =>
                  api.POST(endpointsPath, {
                    params,
                    headers,
                    body,
                  }),
                );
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
            endpoint === undefined ? undefined : "Webhook updated",
          );
        }}
      >
        <Field
          label="HTTPS destination"
          description="The destination is fixed after creation so previously recorded deliveries cannot change destinations."
        >
          {(field) => (
            <Input
              {...field}
              name="url"
              type="url"
              required
              readOnly={endpoint !== undefined}
              defaultValue={endpoint?.url}
            />
          )}
        </Field>
        <fieldset className="grid gap-2">
          <legend className="mb-2 text-sm font-semibold">Subscribed events</legend>
          {eventTypes.map((kind) => (
            <label className="flex items-center gap-2 font-mono text-xs" key={kind}>
              <Checkbox
                checked={events.includes(kind)}
                onChange={(event) => {
                  setEvents(
                    event.target.checked
                      ? [...events, kind]
                      : events.filter((item) => item !== kind),
                  );
                }}
              />
              {kind}
            </label>
          ))}
        </fieldset>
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
            Cancel
          </Button>
          <Button
            variant="primary"
            type="submit"
            busy={command.busy}
            disabled={events.length === 0}
          >
            Save endpoint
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
  const { api, queries } = useUnlocked();
  const command = useCommand();
  return (
    <ModalDialog open title="Rotate webhook secret" dismissible={!command.busy} onClose={onClose}>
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
          label="Overlap (seconds)"
          description="For this duration the old signing secret also remains valid."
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
              defaultValue={3_600}
            />
          )}
        </Field>
        <OneTimeCommandError error={command.error} attempt={attempt} onReset={command.clearError} />
        <div className="flex justify-end gap-2">
          <Button disabled={command.busy} onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" type="submit" busy={command.busy}>
            Rotate secret
          </Button>
        </div>
      </form>
    </ModalDialog>
  );
}
