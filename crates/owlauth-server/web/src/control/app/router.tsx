import type { ReactNode } from "react";
import { createBrowserRouter, Link, Outlet } from "react-router";
import type { RouteObject } from "react-router";

import { readConfiguredBase } from "../../shared/configured-base";
import { EmptyState, PageHeader } from "../../shared/ui";
import { ApplicationDetailPage } from "../pages/ApplicationDetailPage";
import { ApplicationsPage } from "../pages/ApplicationsPage";
import { DeploymentSmtpPage } from "../pages/DeploymentSmtpPage";
import { EmailPage } from "../pages/EmailPage";
import { ProjectOverviewPage } from "../pages/ProjectOverviewPage";
import { ProjectsPage } from "../pages/ProjectsPage";
import { ProjectSettingsPage } from "../pages/ProjectSettingsPage";
import { ProvidersPage } from "../pages/ProvidersPage";
import { ServerKeysPage } from "../pages/ServerKeysPage";
import { SigningKeysPage } from "../pages/SigningKeysPage";
import { SystemStatusPage } from "../pages/SystemStatusPage";
import { UserDetailPage } from "../pages/UserDetailPage";
import { UsersPage } from "../pages/UsersPage";
import { ControlSessionProvider, useControlSession, useUnlocked } from "./ControlSessionProvider";
import { LockedEntry } from "./LockedEntry";
import { ToastProvider } from "./ToastProvider";
import { UnsavedChangesGuard } from "./UnsavedChangesGuard";
import { useRouteId } from "./useRouteIds";
import { WorkspaceShell } from "./WorkspaceShell";

function SessionGate() {
  const { state } = useControlSession();
  return state.status === "unlocked" ? (
    <ToastProvider>
      <UnsavedChangesGuard>
        <WorkspaceShell />
      </UnsavedChangesGuard>
    </ToastProvider>
  ) : (
    <LockedEntry />
  );
}

function Capabilities({ name, children }: { readonly name: string; readonly children: ReactNode }) {
  const { system } = useUnlocked();
  return system.capabilities.includes(name) ? (
    children
  ) : (
    <>
      <PageHeader title="Section unavailable" />
      <EmptyState title="This capability is not enabled in the deployment." />
    </>
  );
}

function ProjectBranch() {
  const projectId = useRouteId("projectId");
  return <Outlet key={projectId} />;
}
function ApplicationRoute() {
  const id = useRouteId("applicationId");
  return <ApplicationDetailPage key={id} />;
}
function UserRoute() {
  const id = useRouteId("userId");
  return <UserDetailPage key={id} />;
}
function NotFound() {
  return (
    <>
      <PageHeader title="Page not found" />
      <EmptyState
        title="The requested Console page does not exist."
        actions={
          <Link className="text-sm text-owl-accent underline" to="/">
            Back to Projects
          </Link>
        }
      />
    </>
  );
}
function RouteFailure() {
  return (
    <main className="mx-auto max-w-2xl p-6">
      <PageHeader title="The Console could not load this page" />
      <p className="mt-4 text-sm">Reload to start a new Console session.</p>
    </main>
  );
}

export const controlRoutes: RouteObject[] = [
  {
    id: "control",
    element: (
      <ControlSessionProvider>
        <SessionGate />
      </ControlSessionProvider>
    ),
    errorElement: <RouteFailure />,
    children: [
      {
        index: true,
        element: (
          <Capabilities name="projects">
            <ProjectsPage />
          </Capabilities>
        ),
      },
      {
        path: "smtp",
        element: (
          <Capabilities name="smtp">
            <DeploymentSmtpPage />
          </Capabilities>
        ),
      },
      { path: "status", element: <SystemStatusPage /> },
      {
        path: "projects/:projectId",
        element: (
          <Capabilities name="projects">
            <ProjectBranch />
          </Capabilities>
        ),
        children: [
          { index: true, element: <ProjectOverviewPage /> },
          { path: "settings", element: <ProjectSettingsPage /> },
          {
            path: "applications",
            element: (
              <Capabilities name="applications">
                <Outlet />
              </Capabilities>
            ),
            children: [
              { index: true, element: <ApplicationsPage /> },
              { path: ":applicationId", element: <ApplicationRoute /> },
            ],
          },
          {
            path: "authentication/providers",
            element: (
              <Capabilities name="providers">
                <ProvidersPage />
              </Capabilities>
            ),
          },
          {
            path: "authentication/email",
            element: (
              <Capabilities name="email">
                <EmailPage />
              </Capabilities>
            ),
          },
          {
            path: "users",
            element: (
              <Capabilities name="users">
                <Outlet />
              </Capabilities>
            ),
            children: [
              { index: true, element: <UsersPage /> },
              { path: ":userId", element: <UserRoute /> },
            ],
          },
          {
            path: "security/signing-keys",
            element: (
              <Capabilities name="signing_keys">
                <SigningKeysPage />
              </Capabilities>
            ),
          },
          {
            path: "security/server-keys",
            element: (
              <Capabilities name="server_keys">
                <ServerKeysPage />
              </Capabilities>
            ),
          },
        ],
      },
      { path: "*", element: <NotFound /> },
    ],
  },
];

export function createControlRouter() {
  // React Router restores view-transition history during browser router initialization,
  // even without transition links. Give it URL/history capabilities, not browser storage.
  const routerWindow = {
    document: { createElement: (tagName: string) => document.createElement(tagName) },
    history: window.history,
    location: window.location,
    addEventListener: (type: string, listener: EventListener) => {
      if (type === "popstate") window.addEventListener(type, listener);
    },
    removeEventListener: (type: string, listener: EventListener) => {
      if (type === "popstate") window.removeEventListener(type, listener);
    },
  };
  return createBrowserRouter(controlRoutes, {
    basename: `${readConfiguredBase("control")}console`,
    window: routerWindow as unknown as Window,
  });
}
