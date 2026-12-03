import { useControlT } from "../i18n";
import { formText } from "../components/formText";
import { useState } from "react";
import { Link } from "react-router";

import { Button, DataTable, Field, Input, PageHeader, Section, Timestamp } from "../../shared/ui";
import { read } from "../api/client";
import type { Schema } from "../api/client";
import { projectParams, usersPath } from "../api/paths";
import { cursorQuery, keys, usePages } from "../api/queries";
import { useUnlocked } from "../app/ControlSessionProvider";
import { projectUrl } from "../app/routes";
import { useRouteId } from "../app/useRouteIds";
import { CommandError, useCommand } from "../components/Command";
import { LoadMore, NoRows, Resource, ResourceStatus } from "../components/Resources";

type User = Schema<"User">;
export function UsersPage() {
  const t = useControlT();
  const projectId = useRouteId("projectId");
  const { api } = useUnlocked();
  const params = projectParams(projectId);
  const page = usePages(keys.resource(projectId, "users"), (client, signal, cursor) =>
    read(client.GET(usersPath, { signal, params: { ...params, query: cursorQuery(cursor) } })),
  );
  const search = useCommand();
  const [result, setResult] = useState<User | null>(null);
  const link = (id: string) => `${projectUrl(projectId)}/users/${encodeURIComponent(id)}`;
  return (
    <>
      <PageHeader eyebrow={t("directory")} title={t("users")} description={t("usersHelp")} />
      <Section title={t("lookupByEmail")} description={t("exactEmailHelp")}>
        <form
          className="flex flex-wrap items-end gap-3"
          onSubmit={(event) => {
            event.preventDefault();
            const email = formText(new FormData(event.currentTarget), "email").trim();
            setResult(null);
            void search.run(async () => {
              setResult(await read(api.POST(`${usersPath}/lookup`, { params, body: { email } })));
            });
          }}
        >
          <Field label={t("exactEmailAddress")}>
            {(field) => <Input {...field} type="email" name="email" required autoComplete="off" />}
          </Field>
          <Button variant="primary" busy={search.busy} type="submit">
            {t("lookupUser")}
          </Button>
        </form>
        {search.error !== null && (
          <div className="mt-3">
            <CommandError error={search.error} />
          </div>
        )}
        {result !== null && (
          <p className="mt-3 text-sm">
            {t("matchingUser")}{" "}
            <Link className="font-mono text-owl-accent underline" to={link(result.id)}>
              {result.id}
            </Link>{" "}
            <ResourceStatus value={result.status} />
          </p>
        )}
      </Section>
      <Section title={t("projectDirectory")} bordered={false}>
        <Resource request={page}>
          {page.items.length === 0 ? (
            <NoRows label={t("userRows")} />
          ) : (
            <DataTable<User>
              label={t("users")}
              rows={page.items}
              rowKey={(user) => user.id}
              columns={[
                {
                  id: "user",
                  header: t("userId"),
                  rowHeader: true,
                  cell: (user) => (
                    <Link className="text-owl-accent underline" to={link(user.id)}>
                      {user.id}
                    </Link>
                  ),
                },
                {
                  id: "status",
                  header: t("status"),
                  cell: (user) => <ResourceStatus value={user.status} />,
                },
                {
                  id: "created",
                  header: t("created"),
                  cell: (user) => <Timestamp value={user.created_at} />,
                },
                {
                  id: "updated",
                  header: t("updated"),
                  cell: (user) => <Timestamp value={user.updated_at} />,
                },
              ]}
            />
          )}
          <LoadMore page={page} />
        </Resource>
      </Section>
    </>
  );
}
