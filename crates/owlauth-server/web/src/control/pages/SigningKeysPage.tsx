import { useControlT } from "../i18n";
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
  Section,
  SpecList,
  Timestamp,
} from "../../shared/ui";
import { tokenIssuer } from "../api/auth-urls";
import { IdempotencyAttempt, read, write } from "../api/client";
import type { Schema } from "../api/client";
import { projectParams, signingPath } from "../api/paths";
import { cursorQuery, keys, usePages, useProject } from "../api/queries";
import { useUnlocked } from "../app/ControlSessionProvider";
import { useRouteId } from "../app/useRouteIds";
import { CommandError, DecisionDialog, useCommand } from "../components/Command";
import { LoadMore, NoRows, Resource, ResourceStatus } from "../components/Resources";

type SigningKey = Schema<"SigningKey">;
export function SigningKeysPage() {
  const t = useControlT();
  const id = useRouteId("projectId");
  const { api, queries, system } = useUnlocked();
  const project = useProject(id);
  const issuer =
    project.data === undefined ? null : tokenIssuer(system.auth_url, project.data.public_id);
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
        eyebrow={t("security")}
        title={t("signingKeys")}
        description={t("signingKeysHelp")}
        actions={
          <Button
            variant="primary"
            onClick={() => {
              setRotate(true);
            }}
          >
            {t("rotateSigningKey")}
          </Button>
        }
      />
      <Section title={t("verificationEndpoints")} description={t("verificationEndpointsHelp")}>
        <Resource request={project}>
          {issuer !== null && (
            <SpecList
              rows={[
                {
                  id: "jwks",
                  term: t("jwksUrl"),
                  value: (
                    <CopyValue value={`${issuer}/.well-known/jwks.json`} label={t("jwksUrl")} />
                  ),
                },
                {
                  id: "issuer",
                  term: t("tokenIssuer"),
                  value: <CopyValue value={issuer} label={t("tokenIssuer")} />,
                },
              ]}
            />
          )}
        </Resource>
      </Section>
      <Resource request={data}>
        {data.items.length === 0 ? (
          <NoRows label={t("signingKeyRows")} />
        ) : (
          <DataTable<SigningKey>
            label={t("signingKeyList")}
            rows={data.items}
            rowKey={(entry) => entry.key_id}
            columns={[
              {
                id: "id",
                header: t("keyId"),
                rowHeader: true,
                cell: (entry) => (
                  <CopyValue
                    value={entry.key_id}
                    label={t("copySigningKeyId", { keyId: entry.key_id })}
                  />
                ),
              },
              {
                id: "provider",
                header: t("keyCustody"),
                cell: (entry) =>
                  entry.provider_id === "software" ? (
                    <div>
                      {t("softwareCustody")}{" "}
                      <code className="block text-xs text-owl-muted">{entry.provider_id}</code>
                    </div>
                  ) : (
                    <code>{entry.provider_id}</code>
                  ),
              },
              {
                id: "status",
                header: t("status"),
                cell: (entry) => <ResourceStatus value={entry.status} />,
              },
              {
                id: "created",
                header: t("created"),
                cell: (entry) => <Timestamp value={entry.created_at} />,
              },
              {
                id: "activates",
                header: t("activates"),
                cell: (entry) => <Timestamp value={entry.activates_at} />,
              },
              {
                id: "verify",
                header: t("verifyUntil"),
                cell: (entry) => <Timestamp value={entry.verify_until} />,
              },
              {
                id: "actions",
                header: t("actions"),
                cell: (entry) =>
                  entry.status !== "revoked" && (
                    <Button
                      size="sm"
                      aria-label={t("revokeNamed", { name: entry.key_id })}
                      onClick={() => {
                        setRevoke(entry);
                      }}
                    >
                      {t("revoke")}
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
            title: "revokeSigningKeyQuestion",
            label: "revokeKey",
            destructive: true,
            description: (t) => t("revokeSigningKeyWarning", { keyId: revoke.key_id }),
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
  const t = useControlT();
  const { api, queries } = useUnlocked();
  const [attempt] = useState(() => new IdempotencyAttempt());
  const command = useCommand();
  return (
    <ModalDialog open title={t("rotateSigningKey")} dismissible={!command.busy} onClose={onClose}>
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
          }, "signingKeyRotationRequested");
        }}
      >
        <Field label={t("activationDelay")} optional>
          {(props) => (
            <Input {...props} name="delay" type="number" min={0} max={2_147_483_647} step={1} />
          )}
        </Field>
        <CommandError error={command.error} />
        <div className="flex justify-end gap-2">
          <Button disabled={command.busy} onClick={onClose}>
            {t("cancel")}
          </Button>
          <Button type="submit" variant="primary" busy={command.busy}>
            {t("rotate")}
          </Button>
        </div>
      </form>
    </ModalDialog>
  );
}
