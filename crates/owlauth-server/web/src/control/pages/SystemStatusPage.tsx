import { useControlT } from "../i18n";
import { CopyValue, PageHeader, Section, SpecList } from "../../shared/ui";
import { read } from "../api/client";
import { ControlRequestError } from "../api/errors";
import { keys, useRead } from "../api/queries";
import { useUnlocked } from "../app/ControlSessionProvider";
import { Resource, ResourceStatus } from "../components/Resources";

export function SystemStatusPage() {
  const t = useControlT();
  const { system } = useUnlocked();
  const descriptor = useRead(keys.deployment("descriptor"), (api, signal) =>
    read(api.GET("/.well-known/owlauth", { signal })),
  );
  const health = useRead(keys.deployment("health"), (api, signal) =>
    read(api.GET("/health", { signal })),
  );
  const readiness = useRead(keys.deployment("readiness"), async (api, signal) => {
    try {
      return (await read(api.GET("/ready", { signal }))).status;
    } catch (error) {
      if (error instanceof ControlRequestError && error.status === 503) return "unavailable";
      throw error;
    }
  });
  return (
    <>
      <PageHeader
        eyebrow={t("deployment")}
        title={t("systemStatus")}
        description={t("systemStatusHelp")}
      />
      <Section title={t("deployment")}>
        <SpecList
          rows={[
            {
              id: "deployment",
              term: t("deploymentId"),
              value: <CopyValue value={system.deployment_id} />,
            },
            { id: "version", term: t("apiVersion"), value: system.api_version },
            {
              id: "capabilities",
              term: t("capabilities"),
              value: (
                <ul className="flex flex-wrap gap-1.5">
                  {system.capabilities.map((capability) => (
                    <li
                      key={capability}
                      className="rounded-full border border-owl-border bg-owl-sidebar px-2.5 py-0.5 text-xs text-owl-muted"
                    >
                      {capability.replaceAll("_", " ")}
                    </li>
                  ))}
                </ul>
              ),
            },
          ]}
        />
      </Section>
      <Section title={t("serviceProbes")}>
        <SpecList
          rows={[
            {
              id: "health",
              term: t("liveness"),
              value: (
                <Resource request={health}>
                  {health.data && <ResourceStatus value={health.data.status} />}
                </Resource>
              ),
            },
            {
              id: "ready",
              term: t("readiness"),
              value: (
                <Resource request={readiness}>
                  {readiness.data && <ResourceStatus value={readiness.data} />}
                </Resource>
              ),
            },
          ]}
        />
      </Section>
      <Section title={t("serviceDiscovery")}>
        <Resource request={descriptor}>
          {descriptor.data && (
            <SpecList
              rows={[
                { id: "product", term: t("product"), value: descriptor.data.product },
                { id: "schema", term: t("discoverySchema"), value: descriptor.data.schema_version },
                {
                  id: "base",
                  term: t("apiBase"),
                  value: <CopyValue value={descriptor.data.api_base_url} />,
                },
                {
                  id: "mcp",
                  term: t("mcpEndpoint"),
                  value:
                    descriptor.data.mcp_url == null ? (
                      "—"
                    ) : (
                      <CopyValue value={descriptor.data.mcp_url} />
                    ),
                },
              ]}
            />
          )}
        </Resource>
      </Section>
    </>
  );
}
