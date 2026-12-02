import { useState } from "react";

import { Button, DataTable, Section, SpecList, Timestamp } from "../../../shared/ui";
import { cursorQuery, usePages, useRead } from "../../api/queries";
import { useUnlocked } from "../../app/ControlSessionProvider";
import { DecisionDialog } from "../../components/Command";
import type { Decision } from "../../components/Command";
import { LoadMore, NoRows, Resource, ResourceStatus } from "../../components/Resources";
import { SmtpEditor, SmtpTestDialog } from "./SmtpForms";
import { smtpApi, smtpKey } from "./smtpApi";
import type { SmtpConfiguration } from "./smtpApi";

export function SmtpConfigurationsPanel({ projectId }: { readonly projectId?: string }) {
  const { api, queries } = useUnlocked();
  const key = smtpKey(projectId);
  const list = usePages(key, (client, signal, cursor) =>
    smtpApi(client, projectId).list(signal, cursorQuery(cursor)),
  );
  const [inspect, setInspect] = useState<string | null>(null);
  const query = useRead(
    [...key, inspect ?? ""],
    (client, signal) => smtpApi(client, projectId).get(inspect ?? "", signal),
    inspect !== null,
  );
  const [create, setCreate] = useState(false);
  const [edit, setEdit] = useState<SmtpConfiguration | null>(null);
  const [test, setTest] = useState(false);
  const [decision, setDecision] = useState<Decision | null>(null);
  const current = query.data;
  return (
    <>
      <Section
        title="SMTP configurations"
        description={
          projectId === undefined
            ? "The active deployment configuration is the fallback for projects without active SMTP."
            : "If this project has no active SMTP configuration, email uses the active deployment default if available."
        }
        actions={
          <Button
            variant="primary"
            onClick={() => {
              setCreate(true);
            }}
          >
            Add SMTP configuration
          </Button>
        }
      >
        <Resource request={list}>
          {list.items.length === 0 ? (
            <NoRows label="SMTP configurations" />
          ) : (
            <DataTable<SmtpConfiguration>
              label="SMTP configurations"
              rows={list.items}
              rowKey={(config) => config.id}
              columns={[
                {
                  id: "name",
                  header: "Configuration",
                  rowHeader: true,
                  cell: (config) => (
                    <Button
                      size="sm"
                      variant="quiet"
                      onClick={() => {
                        setInspect(config.id);
                      }}
                    >
                      {config.name}
                    </Button>
                  ),
                },
                {
                  id: "host",
                  header: "Host",
                  cell: (config) => `${config.host}:${String(config.port)}`,
                },
                {
                  id: "status",
                  header: "Status",
                  cell: (config) => <ResourceStatus value={config.status} />,
                },
                {
                  id: "test",
                  header: "Last test",
                  cell: (config) =>
                    config.last_test_status == null ? (
                      "—"
                    ) : (
                      <ResourceStatus value={config.last_test_status} />
                    ),
                },
              ]}
            />
          )}
          <LoadMore page={list} />
        </Resource>
      </Section>
      {inspect !== null && (
        <Resource request={query}>
          {current && (
            <Section
              title={current.name}
              bordered
              actions={<ResourceStatus value={current.status} />}
            >
              <SpecList
                rows={[
                  { id: "host", term: "Host", value: `${current.host}:${String(current.port)}` },
                  { id: "tls", term: "TLS mode", value: current.tls_mode },
                  { id: "sender", term: "Sender address", value: current.sender_address },
                  {
                    id: "tested",
                    term: "Last tested",
                    value: <Timestamp value={current.last_test_at} />,
                  },
                ]}
              />
              <div className="mt-4 flex flex-wrap gap-2">
                {current.status !== "compromised" && (
                  <>
                    <Button
                      onClick={() => {
                        setEdit(current);
                      }}
                    >
                      Edit configuration
                    </Button>
                    <Button
                      onClick={() => {
                        setTest(true);
                      }}
                    >
                      Test email
                    </Button>
                  </>
                )}
                {current.status !== "active" && current.status !== "compromised" && (
                  <Button
                    disabled={current.last_test_status !== "succeeded"}
                    onClick={() => {
                      setDecision({
                        title: "Activate SMTP configuration?",
                        description:
                          "Activation replaces the currently active configuration in this scope.",
                        label: "Activate",
                        action: async () => {
                          await smtpApi(api, projectId).change(current, "activate");
                          await queries.invalidateQueries({ queryKey: key });
                        },
                      });
                    }}
                  >
                    Activate
                  </Button>
                )}
                {current.status === "active" && (
                  <Button
                    onClick={() => {
                      setDecision({
                        title: "Disable SMTP configuration?",
                        label: "Disable",
                        description:
                          "Email delivery may stop if there is no fallback configuration.",
                        action: async () => {
                          await smtpApi(api, projectId).change(current, "disable");
                          await queries.invalidateQueries({ queryKey: key });
                        },
                      });
                    }}
                  >
                    Disable
                  </Button>
                )}
                {current.status !== "active" && (
                  <Button
                    variant="danger"
                    onClick={() => {
                      setDecision({
                        title: "Delete SMTP configuration?",
                        label: "Delete configuration",
                        destructive: true,
                        action: async () => {
                          await smtpApi(api, projectId).remove(current);
                          setInspect(null);
                          await queries.invalidateQueries({ queryKey: key });
                        },
                      });
                    }}
                  >
                    Delete
                  </Button>
                )}
              </div>
            </Section>
          )}
        </Resource>
      )}
      {create && (
        <SmtpEditor
          projectId={projectId}
          onClose={() => {
            setCreate(false);
          }}
        />
      )}
      {edit && (
        <SmtpEditor
          projectId={projectId}
          initial={edit}
          onClose={() => {
            setEdit(null);
          }}
        />
      )}
      {test && current && (
        <SmtpTestDialog
          projectId={projectId}
          config={current}
          onClose={() => {
            setTest(false);
          }}
        />
      )}
      {decision && (
        <DecisionDialog
          decision={decision}
          onClose={() => {
            setDecision(null);
          }}
        />
      )}
    </>
  );
}
