import { projectUrl } from "../../app/routes";
import { useControlT } from "../../i18n";
import { Link } from "react-router";
import { ProviderIcon, providerBrandIcon } from "../../../shared/brand/ProviderIcon";
import { Section, Switch } from "../../../shared/ui";
import { read, write } from "../../api/client";
import { appParams, applicationPath, projectParams, providersPath } from "../../api/paths";
import { cursorQuery, keys, usePages, useRead } from "../../api/queries";
import { useUnlocked } from "../../app/ControlSessionProvider";
import { CommandError, useCommand } from "../../components/Command";
import { LoadMore, NoRows, Resource, ResourceStatus } from "../../components/Resources";
import { SmtpReadiness } from "../smtp/SmtpReadiness";

export function ApplicationAuthentication({
  projectId,
  applicationId,
}: {
  readonly projectId: string;
  readonly applicationId: string;
}) {
  const t = useControlT();
  const { api, queries, system } = useUnlocked();
  const params = appParams(projectId, applicationId);
  const baseKey = keys.resource(projectId, "application", applicationId);
  const providersEnabled = system.capabilities.includes("providers");
  const emailEnabled = system.capabilities.includes("email");
  const providers = usePages(
    keys.resource(projectId, "providers"),
    (client, signal, cursor) =>
      read(
        client.GET(providersPath, {
          signal,
          params: { ...projectParams(projectId), query: cursorQuery(cursor) },
        }),
      ),
    providersEnabled,
  );
  const assignments = useRead(
    [...baseKey, "providers"],
    (client, signal) => read(client.GET(`${applicationPath}/providers`, { params, signal })),
    providersEnabled,
  );
  const email = useRead(
    [...baseKey, "email"],
    (client, signal) => read(client.GET(`${applicationPath}/email-assignment`, { params, signal })),
    emailEnabled,
  );
  const providerCommand = useCommand();
  const emailCommand = useCommand();
  const emailRevision = email.data?.revision;
  return (
    <div className="grid gap-6">
      {providersEnabled && (
        <Section title={t("providerAssignments")} description={t("providerAssignmentHelp")}>
          <Resource request={providers}>
            <Resource request={assignments}>
              {providers.items.length === 0 ? (
                <div className="grid gap-2">
                  <NoRows label={t("providerRows")} />
                  <Link
                    className="text-sm text-owl-accent underline"
                    to={`${projectUrl(projectId)}/authentication/providers`}
                  >
                    {t("manageProviders")}
                  </Link>
                </div>
              ) : (
                <ul className="-mx-5 -my-5 divide-y divide-owl-border">
                  {providers.items.map((provider) => {
                    const assigned =
                      assignments.data?.items.some(({ provider_id: id }) => id === provider.id) ??
                      false;
                    return (
                      <li
                        key={provider.id}
                        className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 transition-colors hover:bg-owl-surface-subtle/60"
                      >
                        <span className="flex items-center gap-3">
                          <ProviderIcon
                            provider={providerBrandIcon(provider.kind, provider.brand)}
                          />
                          <span className="flex flex-wrap items-baseline gap-2">
                            <span className="font-medium text-owl-ink">
                              {provider.display_name}
                            </span>
                            <code className="font-mono text-xs text-owl-subtle">
                              {provider.key}
                            </code>
                          </span>
                          <ResourceStatus value={provider.status} />
                        </span>
                        <Switch
                          aria-label={t("assignProvider", { provider: provider.display_name })}
                          checked={assigned}
                          disabled={providerCommand.busy}
                          onCheckedChange={(enabled) => {
                            const input = {
                              params: { path: { ...params.path, provider_id: provider.id } },
                            };
                            void providerCommand.run(
                              async () => {
                                if (enabled)
                                  await write(
                                    api.PUT(`${applicationPath}/providers/{provider_id}`, input),
                                  );
                                else
                                  await write(
                                    api.DELETE(`${applicationPath}/providers/{provider_id}`, input),
                                  );
                                await queries.invalidateQueries({
                                  queryKey: baseKey,
                                });
                              },
                              enabled ? "providerAssigned" : "providerUnassigned",
                            );
                          }}
                        >
                          {assigned ? t("assigned") : t("notAssigned")}
                        </Switch>
                      </li>
                    );
                  })}
                </ul>
              )}
              <LoadMore page={providers} />
              <CommandError error={providerCommand.error} />
            </Resource>
          </Resource>
        </Section>
      )}
      {emailEnabled && (
        <Section title={t("passwordlessEmail")} description={t("emailAssignmentHelp")}>
          <Resource request={email}>
            {email.data && (
              <div className="grid gap-3">
                <Switch
                  checked={email.data.enabled}
                  disabled={emailCommand.busy}
                  onCheckedChange={(enabled) => {
                    const revision = emailRevision;
                    if (revision === undefined) return;
                    void emailCommand.run(async () => {
                      await write(
                        api.PUT(`${applicationPath}/email-assignment`, {
                          params,
                          body: { enabled, expected_revision: revision },
                        }),
                      );
                      await queries.invalidateQueries({ queryKey: baseKey });
                    }, "emailAssignmentSaved");
                  }}
                >
                  {t("allowPasswordlessEmail")}
                </Switch>
                {email.data.enabled && <SmtpReadiness projectId={projectId} />}
                <Link
                  className="text-sm text-owl-accent underline"
                  to={`${projectUrl(projectId)}/authentication/email`}
                >
                  {t("configureEmailLogin")}
                </Link>
                <CommandError error={emailCommand.error} />
              </div>
            )}
          </Resource>
        </Section>
      )}
    </div>
  );
}
