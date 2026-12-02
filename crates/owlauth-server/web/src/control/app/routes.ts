export const projectUrl = (id: string) => `/projects/${encodeURIComponent(id)}`;

export const projectNavigation = [
  {
    label: "Project",
    items: [
      { label: "Overview", path: "", capability: "projects" },
      { label: "Applications", path: "applications", capability: "applications" },
      { label: "Settings", path: "settings", capability: "projects" },
    ],
  },
  {
    label: "Authentication",
    items: [
      { label: "Providers", path: "authentication/providers", capability: "providers" },
      { label: "Passwordless Email", path: "authentication/email", capability: "email" },
    ],
  },
  { label: "Directory", items: [{ label: "Users", path: "users", capability: "users" }] },
  {
    label: "Security",
    items: [
      { label: "Signing Keys", path: "security/signing-keys", capability: "signing_keys" },
      { label: "Server Keys", path: "security/server-keys", capability: "server_keys" },
    ],
  },
] as const;
