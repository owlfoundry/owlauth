import { useControlT } from "../i18n";
import { formText } from "../components/formText";
import { Search } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate } from "react-router";

import {
  Button,
  Checkbox,
  CopyValue,
  DataTable,
  EmptyState,
  Field,
  Input,
  ModalDialog,
  PageHeader,
  Timestamp,
  truncateId,
} from "../../shared/ui";
import { IdempotencyAttempt, read } from "../api/client";
import type { Schema } from "../api/client";
import { projectsPath } from "../api/paths";
import { keys, useProjects } from "../api/queries";
import { useUnlocked } from "../app/ControlSessionProvider";
import { projectUrl } from "../app/routes";
import { CommandError, useCommand } from "../components/Command";
import { LoadMore, Resource, ResourceStatus } from "../components/Resources";

export function ProjectsPage() {
  const t = useControlT();
  const projects = useProjects();
  const [search, setSearch] = useState("");
  const [inactive, setInactive] = useState(false);
  const [create, setCreate] = useState(false);
  const term = search.trim().toLowerCase();
  const visible = projects.items.filter(
    (project) =>
      (inactive || project.status !== "disabled") &&
      [project.name, project.public_id, project.id, project.belongs_to ?? ""].some((text) =>
        text.toLowerCase().includes(term),
      ),
  );
  return (
    <>
      <PageHeader
        eyebrow={t("deployment")}
        title={t("projects")}
        description={t("projectsHelp")}
        actions={
          projects.items.length > 0 && (
            <Button
              variant="primary"
              onClick={() => {
                setCreate(true);
              }}
            >
              {t("createProject")}
            </Button>
          )
        }
      />
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative w-full max-w-xs">
          <Search
            size={15}
            aria-hidden="true"
            className="pointer-events-none absolute top-1/2 start-3 -translate-y-1/2 text-owl-subtle"
          />
          <Input
            type="search"
            aria-label={t("searchProjects")}
            value={search}
            placeholder={t("filterProjects")}
            className="ps-9"
            onChange={(event) => {
              setSearch(event.target.value);
            }}
          />
        </div>
        <label className="flex items-center gap-2 text-sm text-owl-muted">
          <Checkbox
            checked={inactive}
            onChange={(event) => {
              setInactive(event.target.checked);
            }}
          />{" "}
          {t("showInactive")}
        </label>
      </div>
      <Resource request={projects}>
        {visible.length === 0 ? (
          projects.items.length === 0 ? (
            <EmptyState
              title={t("noProjects")}
              description={t("projectsEmptyHelp")}
              actions={
                <Button
                  variant="primary"
                  onClick={() => {
                    setCreate(true);
                  }}
                >
                  {t("createProject")}
                </Button>
              }
            />
          ) : (
            <EmptyState
              title={t("noProjectMatches")}
              description={t("projectFiltersHelp")}
              icon={<Search size={17} />}
              actions={
                <Button
                  onClick={() => {
                    setSearch("");
                    setInactive(true);
                  }}
                >
                  {t("resetProjectFilters")}
                </Button>
              }
            />
          )
        ) : (
          <DataTable<Schema<"Project">>
            label={t("projects")}
            rowKey={(project) => project.id}
            rows={visible}
            columns={[
              {
                id: "name",
                header: t("project"),
                rowHeader: true,
                cell: (entry) =>
                  entry.status === "deleting" ? (
                    entry.name
                  ) : (
                    <Link
                      className="font-sans font-semibold text-owl-accent hover:underline"
                      to={projectUrl(entry.id)}
                    >
                      {entry.name}
                    </Link>
                  ),
              },
              {
                id: "public",
                header: t("publicId"),
                cell: (entry) => (
                  <CopyValue
                    value={entry.public_id}
                    displayValue={truncateId(entry.public_id)}
                    label={t("copyNamedPublicId", { name: entry.name })}
                  />
                ),
              },
              { id: "owner", header: t("belongsTo"), cell: (entry) => entry.belongs_to ?? "—" },
              {
                id: "status",
                header: t("status"),
                cell: (entry) => <ResourceStatus value={entry.status} />,
              },
              {
                id: "updated",
                header: t("updated"),
                cell: (entry) => <Timestamp value={entry.updated_at} />,
              },
            ]}
          />
        )}
        <LoadMore page={projects} />
      </Resource>
      {create && (
        <CreateProject
          onClose={() => {
            setCreate(false);
          }}
        />
      )}
    </>
  );
}

function CreateProject({ onClose }: { readonly onClose: () => void }) {
  const t = useControlT();
  const { api, queries } = useUnlocked();
  const navigate = useNavigate();
  const command = useCommand();
  return (
    <ModalDialog open title={t("createProject")} dismissible={!command.busy} onClose={onClose}>
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          const fields = new FormData(event.currentTarget);
          const name = formText(fields, "name").trim();
          const belongsTo = formText(fields, "owner").trim();
          if (!name) return;
          void command.run(async () => {
            const project = await read(
              api.POST(projectsPath, {
                headers: new IdempotencyAttempt().headers,
                body: { name, ...(belongsTo ? { belongs_to: belongsTo } : {}) },
              }),
            );
            await queries.invalidateQueries({ queryKey: keys.projects });
            onClose();
            await navigate(projectUrl(project.id));
          }, "projectCreated");
        }}
      >
        <Field label={t("name")}>
          {(props) => (
            <Input
              {...props}
              name="name"
              placeholder="Acme production"
              required
              autoComplete="off"
              maxLength={128}
            />
          )}
        </Field>
        <Field label={t("belongsTo")} description={t("projectOwnerHelp")} optional>
          {(props) => (
            <Input {...props} name="owner" placeholder="acme" autoComplete="off" maxLength={128} />
          )}
        </Field>
        <CommandError error={command.error} />
        <div className="flex justify-end gap-2">
          <Button disabled={command.busy} onClick={onClose}>
            {t("cancel")}
          </Button>
          <Button type="submit" variant="primary" busy={command.busy}>
            {t("createProject")}
          </Button>
        </div>
      </form>
    </ModalDialog>
  );
}
