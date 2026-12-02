import { formText } from "../components/formText";
import { useState } from "react";

import {
  Button,
  CopyValue,
  DataTable,
  Field,
  InlineAlert,
  Input,
  ModalDialog,
  PageHeader,
  SpecList,
  Timestamp,
} from "../../shared/ui";
import { IdempotencyAttempt, OneTimeAttempt, read, write } from "../api/client";
import type { Schema } from "../api/client";
import { projectParams, serverKeyPath, serverKeysPath } from "../api/paths";
import { cursorQuery, keys, usePages, useRead } from "../api/queries";
import { useUnlocked } from "../app/ControlSessionProvider";
import { useRouteId } from "../app/useRouteIds";
import { DecisionDialog, OneTimeCommandError, useCommand } from "../components/Command";
import { LoadMore, NoRows, Resource, ResourceStatus } from "../components/Resources";
import { useSecretReveal } from "../components/SecretRevealDialog";

type ServerKey = Schema<"ServerKey">;
export function ServerKeysPage() {
  const projectId = useRouteId("projectId");
  const { api, queries } = useUnlocked();
  const queryKey = keys.resource(projectId, "server-keys");
  const params = projectParams(projectId);
  const keysQuery = usePages(queryKey, (client, signal, cursor) =>
    read(client.GET(serverKeysPath, { signal, params: { ...params, query: cursorQuery(cursor) } })),
  );
  const [create, setCreate] = useState(false);
  const [inspect, setInspect] = useState<string | null>(null);
  const [revoke, setRevoke] = useState<ServerKey | null>(null);
  const reveal = useSecretReveal();
  const [creationAttempt] = useState(() => new OneTimeAttempt());
  return (
    <>
      <PageHeader
        eyebrow="Security"
        title="Server Keys"
        description="Manage Project Server API credentials."
        actions={
          <Button
            variant="primary"
            onClick={() => {
              setCreate(true);
            }}
          >
            Create Server Key
          </Button>
        }
      />
      <InlineAlert title="Rotate without an interruption">
        Create a replacement key, deploy it to the backend, confirm requests use the replacement,
        then revoke the old key.
      </InlineAlert>
      <Resource request={keysQuery}>
        {keysQuery.items.length === 0 ? (
          <NoRows label="server keys" />
        ) : (
          <DataTable<ServerKey>
            label="Server keys"
            rowKey={(key) => key.key_id}
            rows={keysQuery.items}
            columns={[
              {
                id: "name",
                header: "Name",
                rowHeader: true,
                cell: (key) => (
                  <Button
                    size="sm"
                    variant="quiet"
                    className="-ml-2.5 font-medium"
                    onClick={() => {
                      setInspect(key.key_id);
                    }}
                  >
                    {key.name}
                  </Button>
                ),
              },
              {
                id: "prefix",
                header: "Prefix",
                cell: (key) => (
                  <code className="font-mono text-xs text-owl-muted">{key.display_prefix}</code>
                ),
              },
              {
                id: "id",
                header: "Key ID",
                cell: (key) => (
                  <CopyValue value={key.key_id} label={`Copy key ID for ${key.name}`} />
                ),
              },
              {
                id: "created",
                header: "Created",
                cell: (key) => <Timestamp value={key.created_at} />,
              },
              {
                id: "used",
                header: "Last used",
                cell: (key) => <Timestamp value={key.last_used_at} />,
              },
              {
                id: "revoked",
                header: "Revoked",
                cell: (key) => <Timestamp value={key.revoked_at} />,
              },
              {
                id: "actions",
                header: "Actions",
                cell: (key) =>
                  key.revoked_at ? (
                    <ResourceStatus value="revoked" />
                  ) : (
                    <Button
                      size="sm"
                      aria-label={`Revoke ${key.name}`}
                      onClick={() => {
                        setRevoke(key);
                      }}
                    >
                      Revoke
                    </Button>
                  ),
              },
            ]}
          />
        )}
        <LoadMore page={keysQuery} />
      </Resource>
      {create && (
        <CreateServerKey
          attempt={creationAttempt}
          projectId={projectId}
          onClose={() => {
            setCreate(false);
          }}
          onCreated={(credential) => {
            setCreate(false);
            reveal.show(
              {
                title: "Store the server key",
                acknowledgement: "I have stored this key securely",
                label: "Server key",
                description:
                  "This credential is shown once. Store it in your secret manager before closing this dialog.",
              },
              credential,
            );
          }}
        />
      )}
      {reveal.dialog}
      {inspect !== null && (
        <InspectKey
          projectId={projectId}
          keyId={inspect}
          onClose={() => {
            setInspect(null);
          }}
        />
      )}
      {revoke !== null && (
        <DecisionDialog
          decision={{
            title: `Revoke ${revoke.name}?`,
            label: "Revoke key",
            destructive: true,
            description: "This credential will stop authorizing requests immediately.",
            action: async () => {
              await write(
                api.POST(`${serverKeyPath}/revoke`, {
                  params: { path: { ...params.path, key_id: revoke.key_id } },
                  headers: new IdempotencyAttempt().headers,
                }),
              );
              await queries.invalidateQueries({ queryKey });
            },
          }}
          onClose={() => {
            setRevoke(null);
          }}
        />
      )}
    </>
  );
}

function InspectKey({
  projectId,
  keyId,
  onClose,
}: {
  readonly projectId: string;
  readonly keyId: string;
  readonly onClose: () => void;
}) {
  const result = useRead(keys.resource(projectId, "server-keys", keyId), (api, signal) =>
    read(
      api.GET(serverKeyPath, {
        signal,
        params: { path: { project_id: projectId, key_id: keyId } },
      }),
    ),
  );
  return (
    <ModalDialog open title="Server key details" onClose={onClose}>
      <Resource request={result}>
        {result.data && (
          <SpecList
            rows={[
              { id: "name", term: "Name", value: result.data.name },
              { id: "id", term: "Key ID", value: <CopyValue value={result.data.key_id} /> },
              { id: "fingerprint", term: "Display prefix", value: result.data.display_prefix },
              {
                id: "revoked",
                term: "Revoked",
                value: <Timestamp value={result.data.revoked_at} />,
              },
            ]}
          />
        )}
      </Resource>
    </ModalDialog>
  );
}

function CreateServerKey({
  attempt,
  projectId,
  onClose,
  onCreated,
}: {
  readonly projectId: string;
  readonly attempt: OneTimeAttempt;
  readonly onClose: () => void;
  readonly onCreated: (secret: string) => void;
}) {
  const { api, queries } = useUnlocked();
  const command = useCommand();
  return (
    <ModalDialog open title="Create Server Key" dismissible={!command.busy} onClose={onClose}>
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          const name = formText(new FormData(event.currentTarget), "name").trim();
          if (!name) return;
          void command.run(async () => {
            const body = { name };
            const { credential } = await attempt.run(body, (headers) =>
              api.POST(serverKeysPath, {
                params: projectParams(projectId),
                headers,
                body,
              }),
            );
            onCreated(credential);
            await queries.invalidateQueries({ queryKey: keys.resource(projectId, "server-keys") });
          });
        }}
      >
        <Field label="Key name">
          {(field) => <Input {...field} name="name" autoComplete="off" required />}
        </Field>
        <OneTimeCommandError error={command.error} attempt={attempt} onReset={command.clearError} />
        <div className="flex justify-end gap-2">
          <Button disabled={command.busy} onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" variant="primary" busy={command.busy}>
            Create key
          </Button>
        </div>
      </form>
    </ModalDialog>
  );
}
