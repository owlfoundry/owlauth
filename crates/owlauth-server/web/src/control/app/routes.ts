import type { ControlMessageKey } from "../i18n";

export const projectUrl = (id: string) => `/projects/${encodeURIComponent(id)}`;

export const projectNavigation = [
  {
    labelKey: "project",
    items: [
      { labelKey: "overview", path: "", capability: "projects" },
      { labelKey: "applications", path: "applications", capability: "applications" },
      { labelKey: "settings", path: "settings", capability: "projects" },
    ],
  },
  {
    labelKey: "authentication",
    items: [
      { labelKey: "providers", path: "authentication/providers", capability: "providers" },
      { labelKey: "passwordlessEmail", path: "authentication/email", capability: "email" },
    ],
  },
  { labelKey: "directory", items: [{ labelKey: "users", path: "users", capability: "users" }] },
  {
    labelKey: "security",
    items: [
      { labelKey: "signingKeys", path: "security/signing-keys", capability: "signing_keys" },
      { labelKey: "serverKeys", path: "security/server-keys", capability: "server_keys" },
    ],
  },
] as const satisfies readonly {
  readonly labelKey: ControlMessageKey;
  readonly items: readonly {
    readonly labelKey: ControlMessageKey;
    readonly path: string;
    readonly capability: string;
  }[];
}[];
