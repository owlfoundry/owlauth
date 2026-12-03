import { ProviderIcon } from "../../../shared/brand/ProviderIcon";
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
        <Section
          title="Provider assignments"
          description="Assignment allows this application to offer the provider when the provider is active."
        >
          <Resource request={providers}>
            <Resource request={assignments}>
              {providers.items.length === 0 ? (
                <NoRows label="providers" />
              ) : (
                <ul className="divide-y divide-owl-border border-y border-owl-border">
                  {providers.items.map((provider) => {
                    const assigned =
                      assignments.data?.items.some(({ provider_id: id }) => id === provider.id) ??
                      false;
                    return (
                      <li
                        key={provider.id}
                        className="flex flex-wrap items-center justify-between gap-3 py-3"
                      >
                        <span className="flex items-center gap-2">
                          <ProviderIcon provider={provider.kind} />
                          {provider.display_name}
                          <ResourceStatus value={provider.status} />
                        </span>
                        <Switch
                          aria-label={`Assign ${provider.display_name}`}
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
                              enabled ? "Provider assigned" : "Provider unassigned",
                            );
                          }}
                        >
                          {assigned ? "Assigned" : "Not assigned"}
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
        <Section
          title="Passwordless Email"
          description="Assign email to this application. Project policy and SMTP readiness determine whether users can sign in."
        >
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
                    }, "Email assignment saved");
                  }}
                >
                  Allow passwordless email
                </Switch>
                {email.data.enabled && <SmtpReadiness projectId={projectId} />}
                <CommandError error={emailCommand.error} />
              </div>
            )}
          </Resource>
        </Section>
      )}
    </div>
  );
}
