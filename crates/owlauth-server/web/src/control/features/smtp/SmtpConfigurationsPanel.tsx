import { useControlT } from "../../i18n";
import { useState } from "react";

import { Button, DataTable, InlineAlert, Section, SpecList, Timestamp } from "../../../shared/ui";
import { cursorQuery, usePages, useRead } from "../../api/queries";
import { useUnlocked } from "../../app/ControlSessionProvider";
import { DecisionDialog } from "../../components/Command";
import type { Decision } from "../../components/Command";
import { LoadMore, NoRows, Resource, ResourceStatus } from "../../components/Resources";
import { SmtpEditor, SmtpTestDialog } from "./SmtpForms";
import { smtpApi, smtpKey } from "./smtpApi";
import type { SmtpConfiguration } from "./smtpApi";

export function SmtpConfigurationsPanel({ projectId }: { readonly projectId?: string }) {
  const t = useControlT();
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
        title={t("smtpConfigurations")}
        bordered={false}
        description={
          projectId === undefined ? t("deploymentSmtpFallback") : t("projectSmtpFallback")
        }
        actions={
          list.items.length > 0 && (
            <Button
              variant="primary"
              onClick={() => {
                setCreate(true);
              }}
            >
              {t("addSmtpConfiguration")}
            </Button>
          )
        }
      >
        <Resource request={list}>
          {list.items.length === 0 ? (
            <NoRows
              label={t("smtpConfigurations")}
              description={t("smtpEmptyHelp")}
              actions={
                <Button
                  variant="primary"
                  onClick={() => {
                    setCreate(true);
                  }}
                >
                  {t("addSmtpConfiguration")}
                </Button>
              }
            />
          ) : (
            <DataTable<SmtpConfiguration>
              label={t("smtpConfigurations")}
              rows={list.items}
              rowKey={(config) => config.id}
              selectedKey={inspect}
              columns={[
                {
                  id: "name",
                  header: t("name"),
                  rowHeader: true,
                  cell: (config) => (
                    <Button
                      size="sm"
                      variant="quiet"
                      className="-ml-2.5"
                      aria-expanded={inspect === config.id}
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
                  header: t("host"),
                  cell: (config) => `${config.host}:${String(config.port)}`,
                },
                {
                  id: "status",
                  header: t("status"),
                  cell: (config) => <ResourceStatus value={config.status} />,
                },
                {
                  id: "test",
                  header: t("lastTest"),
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
              actions={
                <>
                  <ResourceStatus value={current.status} />
                  <Button
                    size="sm"
                    variant="quiet"
                    onClick={() => {
                      setInspect(null);
                    }}
                  >
                    {t("close")}
                  </Button>
                </>
              }
            >
              <SpecList
                rows={[
                  { id: "host", term: t("host"), value: `${current.host}:${String(current.port)}` },
                  {
                    id: "tls",
                    term: t("tlsMode"),
                    value: current.tls_mode === "implicit_tls" ? t("implicitTls") : "STARTTLS",
                  },
                  { id: "sender", term: t("senderAddress"), value: current.sender_address },
                  {
                    id: "tested",
                    term: t("lastTested"),
                    value: <Timestamp value={current.last_test_at} />,
                  },
                ]}
              />
              {current.status === "compromised" && (
                <div className="mt-4">
                  <InlineAlert tone="danger">{t("smtpCompromisedHelp")}</InlineAlert>
                </div>
              )}
              {current.status !== "active" &&
                current.status !== "compromised" &&
                current.last_test_status !== "succeeded" && (
                  <p className="mt-4 text-sm text-owl-muted">{t("smtpNeedsTest")}</p>
                )}
              <div className="mt-4 flex flex-wrap gap-2">
                {current.status !== "compromised" && (
                  <>
                    <Button
                      onClick={() => {
                        setEdit(current);
                      }}
                    >
                      {t("editConfiguration")}
                    </Button>
                    <Button
                      onClick={() => {
                        setTest(true);
                      }}
                    >
                      {t("testEmail")}
                    </Button>
                  </>
                )}
                {current.status !== "active" && current.status !== "compromised" && (
                  <Button
                    disabled={current.last_test_status !== "succeeded"}
                    onClick={() => {
                      setDecision({
                        title: "activateSmtpQuestion",
                        description: "activateSmtpHelp",
                        label: "activate",
                        action: async () => {
                          await smtpApi(api, projectId).change(current, "activate");
                          await queries.invalidateQueries({ queryKey: key });
                        },
                      });
                    }}
                  >
                    {t("activate")}
                  </Button>
                )}
                {current.status === "active" && (
                  <Button
                    onClick={() => {
                      setDecision({
                        title: "disableSmtpQuestion",
                        label: "disable",
                        description: "disableSmtpWarning",
                        action: async () => {
                          await smtpApi(api, projectId).change(current, "disable");
                          await queries.invalidateQueries({ queryKey: key });
                        },
                      });
                    }}
                  >
                    {t("disable")}
                  </Button>
                )}
                {current.status !== "active" && (
                  <Button
                    variant="danger"
                    onClick={() => {
                      setDecision({
                        title: "deleteSmtpQuestion",
                        label: "deleteConfiguration",
                        destructive: true,
                        action: async () => {
                          await smtpApi(api, projectId).remove(current);
                          setInspect(null);
                          await queries.invalidateQueries({ queryKey: key });
                        },
                      });
                    }}
                  >
                    {t("delete")}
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
          onSaved={(config) => {
            setInspect(config.id);
          }}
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
