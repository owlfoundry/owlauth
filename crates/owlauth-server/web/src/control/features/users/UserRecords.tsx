import { useControlT } from "../../i18n";
import { useState } from "react";

import { Button, CopyValue, DataTable, Section, Timestamp, truncateId } from "../../../shared/ui";
import { IdempotencyAttempt, read, write } from "../../api/client";
import type { Schema } from "../../api/client";
import { userParams, userPath } from "../../api/paths";
import { cursorQuery, keys, usePages } from "../../api/queries";
import { useUnlocked } from "../../app/ControlSessionProvider";
import { DecisionDialog } from "../../components/Command";
import { LoadMore, NoRows, Resource, ResourceStatus } from "../../components/Resources";
import { UserEmail } from "./UserEmail";

export interface UserScope {
  readonly projectId: string;
  readonly userId: string;
}
export function useIdentities({ projectId, userId }: UserScope) {
  return usePages(keys.resource(projectId, "user", userId, "identities"), (api, signal, cursor) =>
    read(
      api.GET(`${userPath}/identities`, {
        signal,
        params: { ...userParams(projectId, userId), query: cursorQuery(cursor) },
      }),
    ),
  );
}

export function UserIdentities(scope: UserScope) {
  const t = useControlT();
  const page = useIdentities(scope);
  return (
    <Section title={t("identities")}>
      <Resource request={page}>
        {page.items.length === 0 ? (
          <NoRows label={t("identityRows")} />
        ) : (
          <DataTable<Schema<"UserIdentity">>
            label={t("userIdentities")}
            rows={page.items}
            rowKey={(record) => record.id}
            columns={[
              {
                id: "kind",
                header: t("kind"),
                rowHeader: true,
                cell: (record) =>
                  record.kind === "email"
                    ? t("emailKind")
                    : record.kind === "oidc"
                      ? "OpenID Connect"
                      : "GitHub",
              },
              { id: "issuer", header: t("issuer"), cell: (record) => record.issuer },
              {
                id: "subject",
                header: t("subject"),
                cell: (record) => <CopyValue value={record.subject} />,
              },
              {
                id: "email",
                header: t("emailAddress"),
                wrap: true,
                cell: (record) => <UserEmail email={record.email} inTable />,
              },
              {
                id: "primary",
                header: t("primaryProfile"),
                cell: (record) => (record.primary_profile ? t("yes") : t("no")),
              },
              {
                id: "created",
                header: t("created"),
                cell: (record) => <Timestamp value={record.created_at} />,
              },
            ]}
          />
        )}
        <LoadMore page={page} />
      </Resource>
    </Section>
  );
}

type Session = Schema<"UserSession">;
export function UserSessions({ projectId, userId }: UserScope) {
  const t = useControlT();
  const { api, queries } = useUnlocked();
  const key = keys.resource(projectId, "user", userId, "sessions");
  const params = userParams(projectId, userId);
  const data = usePages(key, (client, signal, cursor) =>
    read(
      client.GET(`${userPath}/sessions`, {
        signal,
        params: { ...params, query: cursorQuery(cursor) },
      }),
    ),
  );
  const [revoke, setRevoke] = useState<Session | null>(null);
  return (
    <div className="grid gap-5">
      <Resource request={data}>
        {(["application", "browser"] as const).map((type) => {
          const label = type === "application" ? t("applicationSessions") : t("browserSessions");
          const rows = data.items.filter(({ kind }) => kind === type);
          return (
            <Section key={type} title={label}>
              {rows.length === 0 ? (
                <NoRows
                  label={t(
                    type === "application" ? "applicationSessionRows" : "browserSessionRows",
                  )}
                />
              ) : (
                <DataTable<Session>
                  label={label}
                  rows={rows}
                  rowKey={(entry) => entry.id}
                  columns={[
                    {
                      id: "id",
                      header: t("sessionId"),
                      rowHeader: true,
                      cell: (entry) => (
                        <CopyValue value={entry.id} displayValue={truncateId(entry.id)} size="xs" />
                      ),
                    },
                    ...(type === "application"
                      ? [
                          {
                            id: "application",
                            header: t("applicationId"),
                            cell: (entry: Session) =>
                              entry.application_id ? (
                                <CopyValue
                                  value={entry.application_id}
                                  displayValue={truncateId(entry.application_id)}
                                  size="xs"
                                />
                              ) : (
                                "—"
                              ),
                          },
                        ]
                      : []),
                    {
                      id: "created",
                      header: t("created"),
                      cell: (entry) => <Timestamp value={entry.created_at} />,
                    },
                    {
                      id: "expires",
                      header: t("expires"),
                      cell: (entry) => <Timestamp value={entry.expires_at} />,
                    },
                    {
                      id: "revoked",
                      header: t("revoked"),
                      cell: (entry) => <Timestamp value={entry.revoked_at} />,
                    },
                    {
                      id: "actions",
                      header: t("actions"),
                      cell: (entry) =>
                        entry.revoked_at == null ? (
                          <Button
                            size="sm"
                            aria-label={t("revokeSessionAria", {
                              kind: t(type === "application" ? "applicationKind" : "browserKind"),
                              sessionId: entry.id,
                            })}
                            onClick={() => {
                              setRevoke(entry);
                            }}
                          >
                            {t("revoke")}
                          </Button>
                        ) : (
                          <ResourceStatus value="revoked" />
                        ),
                    },
                  ]}
                />
              )}
            </Section>
          );
        })}
        <LoadMore page={data} />
      </Resource>
      {revoke !== null && (
        <DecisionDialog
          decision={{
            title: (t) =>
              t("revokeSessionQuestion", {
                kind: t(revoke.kind === "application" ? "applicationKind" : "browserKind"),
              }),
            label: "revokeSession",
            destructive: true,
            action: async () => {
              const operation =
                revoke.kind === "application"
                  ? (`${userPath}/application-sessions/{session_id}/revoke` as const)
                  : (`${userPath}/browser-sessions/{session_id}/revoke` as const);
              await write(
                api.POST(operation, {
                  params: { path: { ...params.path, session_id: revoke.id } },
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
    </div>
  );
}
