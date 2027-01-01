import { useControlT } from "../i18n";
import {
  Activity,
  AppWindow,
  FolderKanban,
  Key,
  KeyRound,
  LayoutDashboard,
  LockKeyhole,
  Mail,
  MailCheck,
  Menu,
  Settings,
  ShieldCheck,
  Users,
} from "lucide-react";
import type { ComponentType } from "react";
import { useEffect, useRef, useState } from "react";
import { Link, NavLink, Outlet, useLocation, useMatches, useNavigate } from "react-router";

import { OwlAuthMark } from "../../shared/brand/OwlAuthMark";
import {
  Button,
  CopyValue,
  InlineAlert,
  LanguageSwitcher,
  Select,
  SideSheet,
  truncateId,
} from "../../shared/ui";
import { read } from "../api/client";
import { appParams, applicationPath } from "../api/paths";
import { keys, useProject, useProjects, useRead } from "../api/queries";
import { useControlSession, useUnlocked } from "./ControlSessionProvider";
import { DocsLink } from "../components/DocsLink";
import { projectNavigation, projectUrl } from "./routes";

type NavIcon = ComponentType<{ readonly size?: number; readonly className?: string }>;

const projectNavIcons: Record<string, NavIcon> = {
  "": LayoutDashboard,
  applications: AppWindow,
  settings: Settings,
  "authentication/providers": ShieldCheck,
  "authentication/email": MailCheck,
  users: Users,
  "security/signing-keys": KeyRound,
  "security/server-keys": Key,
};

function Navigation({
  projectId,
  compactHeader = false,
  onNavigate,
}: {
  readonly projectId?: string | undefined;
  readonly compactHeader?: boolean;
  readonly onNavigate?: (() => void) | undefined;
}) {
  const t = useControlT();
  const { system } = useUnlocked();
  const { lock } = useControlSession();
  return (
    <div
      data-select-viewport={compactHeader ? "" : undefined}
      className={`flex h-full min-h-0 flex-col ${compactHeader ? "overflow-y-auto" : ""}`}
    >
      {!compactHeader && (
        <header className="flex h-14 shrink-0 items-center gap-2.5 border-b border-owl-border px-4">
          <OwlAuthMark size={28} />
          <span className="font-semibold tracking-tight text-owl-ink">OwlAuth</span>
          <span className="rounded-sm border border-owl-accent-border bg-owl-accent-soft px-1.5 py-0.5 font-mono text-[10px] font-semibold tracking-[0.08em] text-owl-accent">
            {t("controlMarker")}
          </span>
        </header>
      )}
      {projectId !== undefined && <ProjectSwitcher projectId={projectId} onNavigate={onNavigate} />}
      <nav
        aria-label={t("console")}
        className={`flex-1 space-y-3 px-3 py-3 ${compactHeader ? "shrink-0" : "overflow-y-auto"}`}
      >
        <div className="grid gap-0.5">
          <p className="owl-marker-label px-2 pb-1">{t("deployment")}</p>
          <NavItem to="/" end icon={FolderKanban} onNavigate={onNavigate}>
            {t("projects")}
          </NavItem>
          {system.capabilities.includes("smtp") && (
            <NavItem to="/smtp" icon={Mail} onNavigate={onNavigate}>
              {t("deploymentSmtp")}
            </NavItem>
          )}
          <NavItem to="/status" icon={Activity} onNavigate={onNavigate}>
            {t("systemStatus")}
          </NavItem>
        </div>
        {projectId !== undefined && (
          <ProjectNavigation projectId={projectId} onNavigate={onNavigate} />
        )}
      </nav>
      <footer className="grid shrink-0 gap-2 border-t border-owl-border bg-owl-sidebar px-4 py-3">
        <div className="flex items-center justify-between gap-2">
          <span className="font-mono text-[11px] uppercase tracking-wider text-owl-subtle">
            {t("deployment")}
          </span>
          <CopyValue
            value={system.deployment_id}
            displayValue={truncateId(system.deployment_id)}
            label={t("copyDeploymentId")}
          />
        </div>
        <Button size="sm" fullWidth onClick={lock}>
          <LockKeyhole size={14} aria-hidden="true" />
          {t("lockConsole")}
        </Button>
      </footer>
    </div>
  );
}

function NavItem({
  to,
  end = false,
  icon: Icon,
  onNavigate,
  children,
}: {
  readonly to: string;
  readonly end?: boolean;
  readonly icon?: NavIcon | undefined;
  readonly onNavigate?: (() => void) | undefined;
  readonly children: string;
}) {
  return (
    <NavLink
      to={to}
      end={end}
      onClick={onNavigate}
      className={({ isActive }) =>
        `relative flex min-h-8 items-center gap-2.5 rounded-md px-2.5 py-1.5 text-sm transition-colors ${isActive ? "bg-owl-accent-soft font-semibold text-owl-accent before:absolute before:inset-y-1.5 before:start-0 before:w-0.5 before:rounded-full before:bg-owl-accent" : "text-owl-muted hover:bg-owl-surface-hover hover:text-owl-ink"}`
      }
    >
      {Icon !== undefined && <Icon size={15} className="shrink-0 opacity-85" />}
      <span className="truncate">{children}</span>
    </NavLink>
  );
}

function ProjectSwitcher({
  projectId,
  onNavigate,
}: {
  readonly projectId: string;
  readonly onNavigate?: (() => void) | undefined;
}) {
  const t = useControlT();
  const projects = useProjects();
  const project = useProject(projectId).data;
  const navigate = useNavigate();
  const listed = projects.items.filter(({ status }) => status !== "deleting");
  const options = listed.map(({ id, name, status }) => ({
    value: id,
    label: name,
    badge: status === "disabled" ? t("projectDisabledBadge") : undefined,
  }));
  if (!options.some(({ value }) => value === projectId))
    options.unshift({
      value: projectId,
      label: project?.name ?? t("currentProject"),
      badge: project?.status === "disabled" ? t("projectDisabledBadge") : undefined,
    });
  return (
    <div className="relative z-30 grid shrink-0 gap-2 border-b border-owl-border px-3 py-3">
      <Select
        aria-label={t("switchProject")}
        value={projectId}
        options={options}
        icon={<FolderKanban size={15} aria-hidden="true" className="shrink-0 text-owl-accent" />}
        className="min-h-9 py-1.5 font-medium"
        onValueChange={(value) => {
          void navigate(projectUrl(value));
          onNavigate?.();
        }}
        footer={
          <>
            {projects.hasNextPage && (
              <Button
                size="sm"
                fullWidth
                variant="quiet"
                busy={projects.isFetchingNextPage}
                onClick={() => {
                  void projects.fetchNextPage();
                }}
              >
                {t("loadMoreProjects")}
              </Button>
            )}
            <Link
              to="/"
              onClick={onNavigate}
              className="block rounded-md px-2 py-1.5 text-sm font-medium text-owl-accent hover:bg-owl-accent-soft"
            >
              {t("viewAllProjects")}
            </Link>
          </>
        }
      />
      {project !== undefined && (
        <dl className="grid gap-0.5 rounded-md border border-owl-border/80 bg-owl-surface/80 px-2.5 py-1.5 text-xs text-owl-muted">
          <div className="flex items-center justify-between gap-2">
            <dt className="shrink-0 text-[11px]">{t("publicIdShort")}</dt>
            <dd>
              <CopyValue
                size="xs"
                value={project.public_id}
                displayValue={truncateId(project.public_id, 6, 3)}
                label={t("copyProjectPublicId")}
              />
            </dd>
          </div>
          <div className="flex items-center justify-between gap-2">
            <dt className="shrink-0 text-[11px]">{t("internalIdShort")}</dt>
            <dd>
              <CopyValue
                size="xs"
                value={project.id}
                displayValue={truncateId(project.id, 6, 3)}
                label={t("copyProjectInternalId")}
              />
            </dd>
          </div>
        </dl>
      )}
    </div>
  );
}

function ProjectNavigation({
  projectId,
  onNavigate,
}: {
  readonly projectId: string;
  readonly onNavigate?: (() => void) | undefined;
}) {
  const t = useControlT();
  const { system } = useUnlocked();
  return (
    <div className="grid gap-3 border-t border-owl-border pt-3">
      {projectNavigation.map(({ labelKey, items }) => {
        const visible = items.filter(({ capability }) => system.capabilities.includes(capability));
        return visible.length === 0 ? null : (
          <div key={labelKey} className="grid gap-0.5">
            <p className="owl-marker-label px-2 pb-1">{t(labelKey)}</p>
            {visible.map((item) => (
              <NavItem
                key={item.path}
                to={
                  item.path === "" ? projectUrl(projectId) : `${projectUrl(projectId)}/${item.path}`
                }
                end={item.path === ""}
                icon={projectNavIcons[item.path]}
                onNavigate={onNavigate}
              >
                {t(item.labelKey)}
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
  const t = useControlT();
  const { pathname } = useLocation();
  if (projectId === undefined)
    return (
      <span className="text-sm font-semibold">
        {pathname === "/smtp"
          ? t("deploymentSmtp")
          : pathname === "/status"
            ? t("systemStatus")
            : t("projects")}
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
  const t = useControlT();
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
    <nav
      aria-label={t("breadcrumb")}
      className="flex min-w-0 items-center gap-1 overflow-hidden text-sm sm:gap-2"
    >
      <Link to="/" className="shrink-0 text-owl-accent hover:underline">
        {t("projects")}
      </Link>
      <span aria-hidden="true" className="text-owl-subtle">
        /
      </span>
      <Link to={projectUrl(projectId)} className="truncate text-owl-accent hover:underline">
        {project?.name ?? t("project")}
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
                className="min-w-0 truncate text-owl-accent hover:underline"
              >
                {t(item.labelKey)}
              </Link>
              <span aria-hidden="true" className="text-owl-subtle">
                /
              </span>
              <span className="truncate font-semibold">{leafLabel}</span>
            </>
          ) : (
            <span className="truncate font-semibold">{t(item.labelKey)}</span>
          )}
        </>
      )}
    </nav>
  );
}

function DisabledProjectBanner({ projectId }: { readonly projectId: string }) {
  const t = useControlT();
  if (useProject(projectId).data?.status !== "disabled") return null;
  return (
    <InlineAlert
      tone="warning"
      actions={
        <Link className="font-semibold underline" to={`${projectUrl(projectId)}/settings`}>
          {t("projectSettings")}
        </Link>
      }
    >
      {t("disabledProject")}
    </InlineAlert>
  );
}

export function WorkspaceShell() {
  const t = useControlT();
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
        {t("skipToContent")}
      </a>
      <aside className="sticky top-0 hidden h-dvh flex-col border-e border-owl-border bg-owl-sidebar lg:flex">
        <Navigation projectId={projectId} />
      </aside>
      {drawerAt === key && (
        <SideSheet open flush title={t("consoleNavigation")} side="start" onClose={close}>
          <Navigation projectId={projectId} compactHeader onNavigate={close} />
        </SideSheet>
      )}
      <div className="min-w-0">
        <header className="sticky top-0 z-20 flex h-14 items-center justify-between gap-2 border-b border-owl-border bg-owl-surface/95 px-3 backdrop-blur-xs sm:px-5 lg:px-8">
          <Button
            iconOnly
            size="sm"
            variant="quiet"
            aria-label={t("openNavigation")}
            className="shrink-0 lg:hidden"
            onClick={() => {
              setDrawerAt(key);
            }}
          >
            <Menu size={20} aria-hidden="true" />
          </Button>
          <div className="min-w-0 grow">
            <Breadcrumbs projectId={projectId} applicationId={applicationId} userId={userId} />
          </div>
          <div className="flex shrink-0 items-center gap-1 sm:gap-2">
            <DocsLink topic="web">{t("docs")}</DocsLink>
            <LanguageSwitcher />
            <Button size="sm" variant="quiet" className="lg:hidden" onClick={lock}>
              {t("lock")}
            </Button>
          </div>
        </header>
        <main
          id="console-main"
          ref={main}
          className="mx-auto grid max-w-[84rem] grid-cols-1 content-start gap-6 px-5 py-6 lg:px-8 lg:py-7"
          tabIndex={-1}
        >
          {projectId !== undefined && <DisabledProjectBanner projectId={projectId} />}
          <Outlet />
        </main>
      </div>
    </div>
  );
}
