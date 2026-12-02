import { useState } from "react";

import { Button, CopyValue, DataTable, Section, Timestamp } from "../../../shared/ui";
import { IdempotencyAttempt, read, write } from "../../api/client";
import type { Schema } from "../../api/client";
import { userParams, userPath } from "../../api/paths";
import { cursorQuery, keys, usePages } from "../../api/queries";
import { useUnlocked } from "../../app/ControlSessionProvider";
import { DecisionDialog } from "../../components/Command";
import { LoadMore, NoRows, Resource, ResourceStatus } from "../../components/Resources";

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
  const page = useIdentities(scope);
  return (
    <Section title="Identities">
      <Resource request={page}>
        {page.items.length === 0 ? (
          <NoRows label="identities" />
        ) : (
          <DataTable<Schema<"UserIdentity">>
            label="User identities"
            rows={page.items}
            rowKey={(record) => record.id}
            columns={[
              { id: "kind", header: "Kind", rowHeader: true, cell: (record) => record.kind },
              { id: "issuer", header: "Issuer", cell: (record) => record.issuer },
              {
                id: "subject",
                header: "Subject",
                cell: (record) => <CopyValue value={record.subject} />,
              },
              {
                id: "primary",
                header: "Primary profile",
                cell: (record) => (record.primary_profile ? "Yes" : "No"),
              },
              {
                id: "created",
                header: "Created",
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
          const label = type === "application" ? "Application sessions" : "Browser sessions";
          const rows = data.items.filter(({ kind }) => kind === type);
          return (
            <Section key={type} title={label}>
              {rows.length === 0 ? (
                <NoRows label={label.toLowerCase()} />
              ) : (
                <DataTable<Session>
                  label={label}
                  rows={rows}
                  rowKey={(entry) => entry.id}
                  columns={[
                    {
                      id: "id",
                      header: "Session ID",
                      rowHeader: true,
                      cell: (entry) => <CopyValue value={entry.id} />,
                    },
                    ...(type === "application"
                      ? [
                          {
                            id: "application",
                            header: "Application ID",
                            cell: (entry: Session) => entry.application_id ?? "—",
                          },
                        ]
                      : []),
                    {
                      id: "created",
                      header: "Created",
                      cell: (entry) => <Timestamp value={entry.created_at} />,
                    },
                    {
                      id: "expires",
                      header: "Expires",
                      cell: (entry) => <Timestamp value={entry.expires_at} />,
                    },
                    {
                      id: "revoked",
                      header: "Revoked",
                      cell: (entry) => <Timestamp value={entry.revoked_at} />,
                    },
                    {
                      id: "actions",
                      header: "Actions",
                      cell: (entry) =>
                        entry.revoked_at == null ? (
                          <Button
                            size="sm"
                            aria-label={`Revoke ${type} session ${entry.id}`}
                            onClick={() => {
                              setRevoke(entry);
                            }}
                          >
                            Revoke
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
            title: `Revoke ${revoke.kind} session?`,
            label: "Revoke session",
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
