import { CopyValue, PageHeader, Section, SpecList } from "../../shared/ui";
import { ControlRequestError, read } from "../api/client";
import { keys, useRead } from "../api/queries";
import { useUnlocked } from "../app/ControlSessionProvider";
import { Resource, ResourceStatus } from "../components/Resources";

export function SystemStatusPage() {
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
        eyebrow="Deployment"
        title="System Status"
        description="Inspect the current Control service and its reported readiness."
      />
      <Section title="Deployment">
        <SpecList
          rows={[
            {
              id: "deployment",
              term: "Deployment ID",
              value: <CopyValue value={system.deployment_id} />,
            },
            { id: "version", term: "API version", value: system.api_version },
            { id: "capabilities", term: "Capabilities", value: system.capabilities.join(", ") },
          ]}
        />
      </Section>
      <Section title="Service probes">
        <SpecList
          rows={[
            {
              id: "health",
              term: "Liveness",
              value: (
                <Resource request={health}>
                  {health.data && <ResourceStatus value={health.data.status} />}
                </Resource>
              ),
            },
            {
              id: "ready",
              term: "Readiness",
              value: (
                <Resource request={readiness}>
                  {readiness.data && <ResourceStatus value={readiness.data} />}
                </Resource>
              ),
            },
          ]}
        />
      </Section>
      <Section title="Service discovery">
        <Resource request={descriptor}>
          {descriptor.data && (
            <SpecList
              rows={[
                { id: "product", term: "Product", value: descriptor.data.product },
                { id: "schema", term: "Discovery schema", value: descriptor.data.schema_version },
                {
                  id: "base",
                  term: "API base",
                  value: <CopyValue value={descriptor.data.api_base_url} />,
                },
                {
                  id: "mcp",
                  term: "MCP endpoint",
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
