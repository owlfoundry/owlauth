import { LockKeyhole, Menu } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link, NavLink, Outlet, useLocation, useMatches, useNavigate } from "react-router";

import { OwlAuthMark } from "../../shared/brand/OwlAuthMark";
import { Button, CopyValue, InlineAlert, Select, SideSheet, truncateId } from "../../shared/ui";
import { read } from "../api/client";
import { appParams, applicationPath } from "../api/paths";
import { keys, useProject, useProjects, useRead } from "../api/queries";
import { useControlSession, useUnlocked } from "./ControlSessionProvider";
import { projectNavigation, projectUrl } from "./routes";

function Navigation({
  projectId,
  compactHeader = false,
  onNavigate,
}: {
  readonly projectId?: string | undefined;
  readonly compactHeader?: boolean;
  readonly onNavigate?: (() => void) | undefined;
}) {
  const { system } = useUnlocked();
  const { lock } = useControlSession();
  return (
    <div className="flex h-full min-h-0 flex-col">
      {!compactHeader && (
        <header className="flex h-14 shrink-0 items-center gap-2.5 border-b border-owl-border px-4">
          <OwlAuthMark size={28} />
          <span className="font-semibold tracking-tight text-owl-ink">OwlAuth</span>
          <span className="rounded-sm border border-owl-accent-border bg-owl-accent-soft px-1.5 py-0.5 font-mono text-[10px] font-semibold tracking-[0.08em] text-owl-accent">
            CONTROL
          </span>
        </header>
      )}
      <nav aria-label="Console" className="flex-1 space-y-4 overflow-y-auto px-3 py-4">
        <div className="grid gap-0.5">
          <p className="owl-marker-label px-2 pb-1">Deployment</p>
          <NavItem to="/" end onNavigate={onNavigate}>
            Projects
          </NavItem>
          {system.capabilities.includes("smtp") && (
            <NavItem to="/smtp" onNavigate={onNavigate}>
              Deployment SMTP
            </NavItem>
          )}
          <NavItem to="/status" onNavigate={onNavigate}>
            System Status
          </NavItem>
        </div>
        {projectId !== undefined && (
          <ProjectNavigation projectId={projectId} onNavigate={onNavigate} />
        )}
      </nav>
      <footer className="grid shrink-0 gap-2 border-t border-owl-border bg-owl-sidebar px-4 py-3">
        <div className="flex items-center justify-between gap-2">
          <span className="font-mono text-[11px] uppercase tracking-wider text-owl-subtle">
            Deployment
          </span>
          <CopyValue
            value={system.deployment_id}
            displayValue={truncateId(system.deployment_id)}
            label="Copy deployment ID"
          />
        </div>
        <Button size="sm" fullWidth onClick={lock}>
          <LockKeyhole size={14} aria-hidden="true" />
          Lock console
        </Button>
      </footer>
    </div>
  );
}

function NavItem({
  to,
  end = false,
  onNavigate,
  children,
}: {
  readonly to: string;
  readonly end?: boolean;
  readonly onNavigate?: (() => void) | undefined;
  readonly children: string;
}) {
  return (
    <NavLink
      to={to}
      end={end}
      onClick={onNavigate}
      className={({ isActive }) =>
        `flex min-h-8 items-center rounded-sm border-l-2 px-2 text-sm ${isActive ? "border-owl-accent bg-owl-accent-soft font-semibold text-owl-accent" : "border-transparent text-owl-muted hover:bg-owl-surface-hover hover:text-owl-ink"}`
      }
    >
      {children}
    </NavLink>
  );
}

function ProjectNavigation({
  projectId,
  onNavigate,
}: {
  readonly projectId: string;
  readonly onNavigate?: (() => void) | undefined;
}) {
  const { system } = useUnlocked();
  const projects = useProjects();
  const project = useProject(projectId).data;
  const navigate = useNavigate();
  const listed = projects.items.filter(({ status }) => status !== "deleting");
  return (
    <div className="grid gap-4 border-t border-owl-border pt-4">
      <div className="grid gap-2">
        <Select
          aria-label="Switch project"
          value={projectId}
          onChange={(event) => {
            void navigate(projectUrl(event.target.value));
          }}
        >
          {!listed.some(({ id }) => id === projectId) && (
            <option value={projectId}>{project?.name ?? "Current project"}</option>
          )}
          {listed.map(({ id, name, status }) => (
            <option key={id} value={id}>
              {name}
              {status === "disabled" ? " (disabled)" : ""}
            </option>
          ))}
        </Select>
        {projects.hasNextPage && (
          <Button
            size="sm"
            variant="quiet"
            busy={projects.isFetchingNextPage}
            onClick={() => {
              void projects.fetchNextPage();
            }}
          >
            Load more projects
          </Button>
        )}
        {project !== undefined && (
          <dl className="grid grid-cols-[auto_minmax(0,1fr)] items-center gap-x-2 text-xs text-owl-muted">
            <dt>Public</dt>
            <dd>
              <CopyValue
                value={project.public_id}
                displayValue={truncateId(project.public_id, 6, 3)}
                label="Copy project public ID"
              />
            </dd>
            <dt>Internal</dt>
            <dd>
              <CopyValue
                value={project.id}
                displayValue={truncateId(project.id, 6, 3)}
                label="Copy project internal ID"
              />
            </dd>
          </dl>
        )}
      </div>
      {projectNavigation.map(({ label, items }) => {
        const visible = items.filter(({ capability }) => system.capabilities.includes(capability));
        return visible.length === 0 ? null : (
          <div key={label} className="grid gap-1">
            <p className="owl-marker-label px-2 pb-1">{label}</p>
            {visible.map((item) => (
              <NavItem
                key={item.label}
                to={
                  item.path === "" ? projectUrl(projectId) : `${projectUrl(projectId)}/${item.path}`
                }
                end={item.path === ""}
                onNavigate={onNavigate}
              >
                {item.label}
              </NavItem>
            ))}
          </div>
        );
      })}
    </div>
  );
}

function Breadcrumbs({
  projectId,
  applicationId,
  userId,
}: {
  readonly projectId?: string | undefined;
  readonly applicationId?: string | undefined;
  readonly userId?: string | undefined;
}) {
  const { pathname } = useLocation();
  if (projectId === undefined)
    return (
      <span className="text-sm font-semibold">
        {pathname === "/smtp"
          ? "Deployment SMTP"
          : pathname === "/status"
            ? "System Status"
            : "Projects"}
      </span>
    );
  return <ProjectBreadcrumbs projectId={projectId} applicationId={applicationId} userId={userId} />;
}

function ProjectBreadcrumbs({
  projectId,
  applicationId,
  userId,
}: {
  readonly projectId: string;
  readonly applicationId?: string | undefined;
  readonly userId?: string | undefined;
}) {
  const { pathname } = useLocation();
  const project = useProject(projectId).data;
  const app = useRead(
    keys.resource(projectId, "applications", applicationId ?? ""),
    (api, signal) =>
      read(api.GET(applicationPath, { signal, params: appParams(projectId, applicationId ?? "") })),
    applicationId !== undefined,
  ).data;
  const section = pathname.split("/").slice(3).join("/");
  const item = projectNavigation
    .flatMap(({ items }) => [...items])
    .find(({ path }) => path === section || (path !== "" && section.startsWith(`${path}/`)));
  const leafLabel =
    applicationId !== undefined
      ? (app?.name ?? truncateId(applicationId))
      : userId !== undefined
        ? truncateId(userId)
        : undefined;
  return (
    <nav aria-label="Breadcrumb" className="flex min-w-0 items-center gap-2 text-sm">
      <Link to="/" className="shrink-0 text-owl-accent hover:underline">
        Projects
      </Link>
      <span aria-hidden="true" className="text-owl-subtle">
        /
      </span>
      <Link to={projectUrl(projectId)} className="truncate text-owl-accent hover:underline">
        {project?.name ?? "Project"}
      </Link>
      {item !== undefined && (
        <>
          <span aria-hidden="true" className="text-owl-subtle">
            /
          </span>
          {leafLabel !== undefined ? (
            <>
              <Link
                to={`${projectUrl(projectId)}/${item.path}`}
                className="shrink-0 text-owl-accent hover:underline"
              >
                {item.label}
              </Link>
              <span aria-hidden="true" className="text-owl-subtle">
                /
              </span>
              <span className="truncate font-semibold">{leafLabel}</span>
            </>
          ) : (
            <span className="truncate font-semibold">{item.label}</span>
          )}
        </>
      )}
    </nav>
  );
}

function DisabledProjectBanner({ projectId }: { readonly projectId: string }) {
  if (useProject(projectId).data?.status !== "disabled") return null;
  return (
    <InlineAlert
      tone="warning"
      actions={
        <Link className="font-semibold underline" to={`${projectUrl(projectId)}/settings`}>
          Project Settings
        </Link>
      }
    >
      This project is disabled. Users cannot sign in until it is re-enabled.
    </InlineAlert>
  );
}

export function WorkspaceShell() {
  const params = useMatches().at(-1)?.params;
  const projectId = params?.["projectId"];
  const applicationId = params?.["applicationId"];
  const userId = params?.["userId"];
  const { pathname, hash, key } = useLocation();
  const { lock } = useControlSession();
  const [drawerAt, setDrawerAt] = useState<string | null>(null);
  const main = useRef<HTMLElement>(null);
  useEffect(() => {
    main.current?.querySelector("h1")?.focus();
  }, [pathname]);
  useEffect(() => {
    if (hash === "#project-smtp") main.current?.querySelector<HTMLElement>(hash)?.focus();
  }, [hash, key]);
  const close = () => {
    setDrawerAt(null);
  };
  return (
    <div className="min-h-dvh lg:grid lg:grid-cols-[256px_minmax(0,1fr)]">
      <a
        href="#console-main"
        className="sr-only focus:not-sr-only focus:fixed focus:z-50 focus:bg-owl-surface focus:p-2"
      >
        Skip to content
      </a>
      <aside className="sticky top-0 hidden h-dvh flex-col border-r border-owl-border bg-owl-sidebar lg:flex">
        <Navigation projectId={projectId} />
      </aside>
      {drawerAt === key && (
        <SideSheet open flush title="Console navigation" side="left" onClose={close}>
          <Navigation projectId={projectId} compactHeader onNavigate={close} />
        </SideSheet>
      )}
      <div className="min-w-0">
        <header className="sticky top-0 z-20 flex h-14 items-center justify-between gap-2 border-b border-owl-border bg-owl-surface/95 px-5 backdrop-blur-xs lg:px-8">
          <Button
            iconOnly
            size="sm"
            variant="quiet"
            aria-label="Open navigation"
            className="lg:hidden"
            onClick={() => {
              setDrawerAt(key);
            }}
          >
            <Menu size={20} aria-hidden="true" />
          </Button>
          <div className="min-w-0 grow">
            <Breadcrumbs projectId={projectId} applicationId={applicationId} userId={userId} />
          </div>
          <Button size="sm" variant="quiet" className="lg:hidden" onClick={lock}>
            Lock
          </Button>
        </header>
        <main
          id="console-main"
          ref={main}
          className="mx-auto grid max-w-[84rem] content-start gap-6 px-5 py-6 lg:px-8 lg:py-7"
          tabIndex={-1}
        >
          {projectId !== undefined && <DisabledProjectBanner projectId={projectId} />}
          <Outlet />
        </main>
      </div>
    </div>
  );
}
