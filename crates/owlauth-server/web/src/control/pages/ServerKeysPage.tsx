import { useControlT } from "../i18n";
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
  truncateId,
} from "../../shared/ui";
import { IdempotencyAttempt, OneTimeAttempt, read, write } from "../api/client";
import type { Schema } from "../api/client";
import { projectParams, serverKeyPath, serverKeysPath } from "../api/paths";
import { cursorQuery, keys, usePages, useRead } from "../api/queries";
import { useUnlocked } from "../app/ControlSessionProvider";
import { useRouteId } from "../app/useRouteIds";
import { DecisionDialog, OneTimeCommandError, useCommand } from "../components/Command";
import { DocsLink } from "../components/DocsLink";
import { LoadMore, NoRows, Resource, ResourceStatus } from "../components/Resources";
import { useSecretReveal } from "../components/SecretRevealDialog";

type ServerKey = Schema<"ServerKey">;
export function ServerKeysPage() {
  const t = useControlT();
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
        eyebrow={t("security")}
        title={t("serverKeys")}
        description={
          <>
            {t("serverKeysHelp")} <DocsLink topic="security">{t("docs")}</DocsLink>
          </>
        }
        actions={
          keysQuery.items.length > 0 && (
            <Button
              variant="primary"
              onClick={() => {
                setCreate(true);
              }}
            >
              {t("createServerKey")}
            </Button>
          )
        }
      />
      <InlineAlert title={t("serverKeyRotation")}>{t("serverKeyRotationHelp")}</InlineAlert>
      <Resource request={keysQuery}>
        {keysQuery.items.length === 0 ? (
          <NoRows
            label={t("serverKeyRows")}
            description={t("serverKeysEmptyHelp")}
            actions={
              <Button
                variant="primary"
                onClick={() => {
                  setCreate(true);
                }}
              >
                {t("createServerKey")}
              </Button>
            }
          />
        ) : (
          <DataTable<ServerKey>
            label={t("serverKeyList")}
            rowKey={(key) => key.key_id}
            rows={keysQuery.items}
            columns={[
              {
                id: "name",
                header: t("name"),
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
                header: t("prefix"),
                cell: (key) => (
                  <code className="font-mono text-xs text-owl-muted">{key.display_prefix}</code>
                ),
              },
              {
                id: "id",
                header: t("keyId"),
                cell: (key) => (
                  <CopyValue
                    size="xs"
                    displayValue={truncateId(key.key_id)}
                    value={key.key_id}
                    label={t("copyNamedKeyId", { name: key.name })}
                  />
                ),
              },
              {
                id: "created",
                header: t("created"),
                cell: (key) => <Timestamp value={key.created_at} />,
              },
              {
                id: "used",
                header: t("lastUsed"),
                cell: (key) => <Timestamp value={key.last_used_at} />,
              },
              {
                id: "revoked",
                header: t("revoked"),
                cell: (key) => <Timestamp value={key.revoked_at} />,
              },
              {
                id: "actions",
                header: t("actions"),
                cell: (key) =>
                  key.revoked_at ? (
                    <ResourceStatus value="revoked" />
                  ) : (
                    <Button
                      size="sm"
                      aria-label={t("revokeNamed", { name: key.name })}
                      onClick={() => {
                        setRevoke(key);
                      }}
                    >
                      {t("revoke")}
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
                title: "storeServerKey",
                acknowledgement: "acknowledgeServerKey",
                label: "serverKey",
                description: "serverKeySecretHelp",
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
            title: (t) => t("revokeNamedQuestion", { name: revoke.name }),
            label: "revokeKey",
            destructive: true,
            description: "revokeServerKeyWarning",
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
  const t = useControlT();
  const result = useRead(keys.resource(projectId, "server-keys", keyId), (api, signal) =>
    read(
      api.GET(serverKeyPath, {
        signal,
        params: { path: { project_id: projectId, key_id: keyId } },
      }),
    ),
  );
  return (
    <ModalDialog open title={t("serverKeyDetails")} onClose={onClose}>
      <Resource request={result}>
        {result.data && (
          <SpecList
            rows={[
              { id: "name", term: t("name"), value: result.data.name },
              { id: "id", term: t("keyId"), value: <CopyValue value={result.data.key_id} /> },
              { id: "fingerprint", term: t("displayPrefix"), value: result.data.display_prefix },
              {
                id: "created",
                term: t("created"),
                value: <Timestamp value={result.data.created_at} />,
              },
              {
                id: "used",
                term: t("lastUsed"),
                value: <Timestamp value={result.data.last_used_at} />,
              },
              {
                id: "revoked",
                term: t("revoked"),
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
  const t = useControlT();
  const { api, queries } = useUnlocked();
  const command = useCommand();
  return (
    <ModalDialog open title={t("createServerKey")} dismissible={!command.busy} onClose={onClose}>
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
        <Field label={t("keyName")}>
          {(field) => (
            <Input
              {...field}
              name="name"
              placeholder="Backend production"
              autoComplete="off"
              maxLength={128}
              required
            />
          )}
        </Field>
        <OneTimeCommandError error={command.error} attempt={attempt} onReset={command.clearError} />
        <div className="flex justify-end gap-2">
          <Button disabled={command.busy} onClick={onClose}>
            {t("cancel")}
          </Button>
          <Button type="submit" variant="primary" busy={command.busy}>
            {t("createKey")}
          </Button>
        </div>
      </form>
    </ModalDialog>
  );
}
