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
      <PageHeader
        eyebrow="Directory"
        title="Users"
        description="Inspect project users, identities, and active sessions."
      />
      <Section
        title="Look up by email"
        description="Enter an exact email address associated with a user. This does not search by partial address."
      >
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
          <Field label="Exact email address">
            {(field) => <Input {...field} type="email" name="email" required autoComplete="off" />}
          </Field>
          <Button variant="primary" busy={search.busy} type="submit">
            Look up user
          </Button>
        </form>
        {search.error !== null && (
          <div className="mt-3">
            <CommandError error={search.error} />
          </div>
        )}
        {result !== null && (
          <p className="mt-3 text-sm">
            Matching user:{" "}
            <Link className="font-mono text-owl-accent underline" to={link(result.id)}>
              {result.id}
            </Link>{" "}
            <ResourceStatus value={result.status} />
          </p>
        )}
      </Section>
      <Section title="Project directory">
        <Resource request={page}>
          {page.items.length === 0 ? (
            <NoRows label="users" />
          ) : (
            <DataTable<User>
              label="Users"
              rows={page.items}
              rowKey={(user) => user.id}
              columns={[
                {
                  id: "user",
                  header: "User ID",
                  rowHeader: true,
                  cell: (user) => (
                    <Link className="text-owl-accent underline" to={link(user.id)}>
                      {user.id}
                    </Link>
                  ),
                },
                {
                  id: "status",
                  header: "Status",
                  cell: (user) => <ResourceStatus value={user.status} />,
                },
                {
                  id: "created",
                  header: "Created",
                  cell: (user) => <Timestamp value={user.created_at} />,
                },
                {
                  id: "updated",
                  header: "Updated",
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
