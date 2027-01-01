import { useControlT } from "../i18n";
import { formText } from "../components/formText";
import { useState } from "react";
import { Link } from "react-router";

import {
  Button,
  CopyValue,
  DataTable,
  Field,
  InlineAlert,
  Input,
  PageHeader,
  Section,
  Timestamp,
  truncateId,
} from "../../shared/ui";
import { read } from "../api/client";
import { ControlRequestError } from "../api/errors";
import type { Schema } from "../api/client";
import { projectParams, usersPath } from "../api/paths";
import { cursorQuery, keys, usePages } from "../api/queries";
import { useUnlocked } from "../app/ControlSessionProvider";
import { projectUrl } from "../app/routes";
import { useRouteId } from "../app/useRouteIds";
import { CommandError, useCommand } from "../components/Command";
import { LoadMore, NoRows, Resource, ResourceStatus } from "../components/Resources";
import { UserEmail } from "../features/users/UserEmail";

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
  const [notFound, setNotFound] = useState(false);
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
            if (search.busy) return;
            setResult(null);
            setNotFound(false);
            void search.run(async () => {
              try {
                setResult(await read(api.POST(`${usersPath}/lookup`, { params, body: { email } })));
              } catch (error) {
                if (error instanceof ControlRequestError && error.status === 404) setNotFound(true);
                else throw error;
              }
            });
          }}
        >
          <div className="w-full sm:max-w-sm">
            <Field label={t("exactEmailAddress")}>
              {(field) => (
                <Input
                  {...field}
                  type="email"
                  name="email"
                  placeholder="name@example.com"
                  required
                  autoComplete="off"
                />
              )}
            </Field>
          </div>
          <Button variant="primary" busy={search.busy} type="submit">
            {t("lookupUser")}
          </Button>
        </form>
        {search.error !== null && (
          <div className="mt-3">
            <CommandError error={search.error} />
          </div>
        )}
        {notFound && (
          <div className="mt-3">
            <InlineAlert>{t("noUserForEmail")}</InlineAlert>
          </div>
        )}
        {result !== null && (
          <div className="mt-3 flex flex-wrap items-center gap-2 text-sm">
            {t("matchingUser")}{" "}
            <Link
              className="min-w-0 break-all font-mono text-owl-accent underline"
              to={link(result.id)}
            >
              {result.id}
            </Link>{" "}
            <CopyValue size="xs" value={result.id} displayValue="" label={t("copyUserId")} />
            <UserEmail email={result.email} />
            <ResourceStatus value={result.status} />
          </div>
        )}
      </Section>
      <Section title={t("projectDirectory")} bordered={false}>
        <Resource request={page}>
          {page.items.length === 0 ? (
            <NoRows label={t("userRows")} description={t("usersEmptyHelp")} />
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
                    <span className="inline-flex items-center gap-1">
                      <Link
                        className="font-mono text-xs text-owl-accent underline"
                        title={user.id}
                        to={link(user.id)}
                      >
                        {truncateId(user.id)}
                      </Link>
                      <CopyValue
                        size="xs"
                        value={user.id}
                        displayValue=""
                        label={t("copyUserId")}
                      />
                    </span>
                  ),
                },
                {
                  id: "email",
                  header: t("emailAddress"),
                  wrap: true,
                  cell: (user) => <UserEmail email={user.email} inTable />,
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
