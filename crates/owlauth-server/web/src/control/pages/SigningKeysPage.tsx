import { formText } from "../components/formText";
import { useState } from "react";

import {
  Button,
  CopyValue,
  DataTable,
  Field,
  Input,
  ModalDialog,
  PageHeader,
  Timestamp,
} from "../../shared/ui";
import { IdempotencyAttempt, read, write } from "../api/client";
import type { Schema } from "../api/client";
import { projectParams, signingPath } from "../api/paths";
import { cursorQuery, keys, usePages } from "../api/queries";
import { useUnlocked } from "../app/ControlSessionProvider";
import { useRouteId } from "../app/useRouteIds";
import { CommandError, DecisionDialog, useCommand } from "../components/Command";
import { LoadMore, NoRows, Resource, ResourceStatus } from "../components/Resources";

type SigningKey = Schema<"SigningKey">;
export function SigningKeysPage() {
  const id = useRouteId("projectId");
  const { api, queries } = useUnlocked();
  const key = keys.resource(id, "signing-keys");
  const data = usePages(key, (client, signal, cursor) =>
    read(
      client.GET(signingPath, {
        signal,
        params: { ...projectParams(id), query: cursorQuery(cursor) },
      }),
    ),
  );
  const [rotate, setRotate] = useState(false);
  const [revoke, setRevoke] = useState<SigningKey | null>(null);
  return (
    <>
      <PageHeader
        eyebrow="Security"
        title="Signing Keys"
        description="Manage Project token signing keys and their verification windows."
        actions={
          <Button
            variant="primary"
            onClick={() => {
              setRotate(true);
            }}
          >
            Rotate Signing Key
          </Button>
        }
      />
      <Resource request={data}>
        {data.items.length === 0 ? (
          <NoRows label="signing keys" />
        ) : (
          <DataTable<SigningKey>
            label="Signing keys"
            rows={data.items}
            rowKey={(entry) => entry.key_id}
            columns={[
              {
                id: "id",
                header: "Key ID",
                rowHeader: true,
                cell: (entry) => (
                  <CopyValue value={entry.key_id} label={`Copy signing key ID ${entry.key_id}`} />
                ),
              },
              { id: "provider", header: "Provider", cell: (entry) => entry.provider_id },
              {
                id: "status",
                header: "Status",
                cell: (entry) => <ResourceStatus value={entry.status} />,
              },
              {
                id: "created",
                header: "Created",
                cell: (entry) => <Timestamp value={entry.created_at} />,
              },
              {
                id: "activates",
                header: "Activates",
                cell: (entry) => <Timestamp value={entry.activates_at} />,
              },
              {
                id: "verify",
                header: "Verify until",
                cell: (entry) => <Timestamp value={entry.verify_until} />,
              },
              {
                id: "actions",
                header: "Actions",
                cell: (entry) =>
                  entry.status !== "revoked" && (
                    <Button
                      size="sm"
                      aria-label={`Revoke ${entry.key_id}`}
                      onClick={() => {
                        setRevoke(entry);
                      }}
                    >
                      Revoke
                    </Button>
                  ),
              },
            ]}
          />
        )}
        <LoadMore page={data} />
      </Resource>
      {rotate && (
        <RotateSigningKey
          projectId={id}
          onClose={() => {
            setRotate(false);
          }}
        />
      )}
      {revoke !== null && (
        <DecisionDialog
          decision={{
            title: "Revoke signing key?",
            label: "Revoke key",
            destructive: true,
            description: `Tokens signed with ${revoke.key_id} can no longer be verified once this key is revoked.`,
            action: async () => {
              await write(
                api.POST(`${signingPath}/{key_id}/revoke`, {
                  params: { path: { project_id: id, key_id: revoke.key_id } },
                  headers: new IdempotencyAttempt().headers,
                }),
              );
              await queries.invalidateQueries({ queryKey: key });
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

function RotateSigningKey({
  projectId,
  onClose,
}: {
  readonly projectId: string;
  readonly onClose: () => void;
}) {
  const { api, queries } = useUnlocked();
  const [attempt] = useState(() => new IdempotencyAttempt());
  const command = useCommand();
  return (
    <ModalDialog open title="Rotate Signing Key" dismissible={!command.busy} onClose={onClose}>
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          const delay = formText(new FormData(event.currentTarget), "delay");
          void command.run(async () => {
            await write(
              api.POST(`${signingPath}/rotate`, {
                params: projectParams(projectId),
                headers: attempt.headers,
                body: delay === "" ? {} : { activation_delay_seconds: Number(delay) },
              }),
            );
            await queries.invalidateQueries({ queryKey: keys.resource(projectId, "signing-keys") });
            onClose();
          }, "Signing key rotation requested");
        }}
      >
        <Field label="Activation delay (seconds)" optional>
          {(props) => (
            <Input {...props} name="delay" type="number" min={0} max={2_147_483_647} step={1} />
          )}
        </Field>
        <CommandError error={command.error} />
        <div className="flex justify-end gap-2">
          <Button disabled={command.busy} onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" variant="primary" busy={command.busy}>
            Rotate
          </Button>
        </div>
      </form>
    </ModalDialog>
  );
}
