import { useState } from "react";

import { useLocale } from "../../../shared/i18n";
import { Button, Field, InlineAlert, Input, Section, Select, Switch } from "../../../shared/ui";
import { read } from "../../api/client";
import type { Schema } from "../../api/client";
import { ControlRequestError } from "../../api/errors";
import { appParams, applicationPath } from "../../api/paths";
import { keys, useRead } from "../../api/queries";
import { useUnlocked } from "../../app/ControlSessionProvider";
import { useToast } from "../../app/ToastProvider";
import { useUnsavedChanges } from "../../app/UnsavedChangesGuard";
import { CommandError, useCommand } from "../../components/Command";
import { Resource } from "../../components/Resources";
import { useControlT } from "../../i18n";

const route = `${applicationPath}/session-policy` as const;
const minSeconds = 60;
const maxSeconds = 31_536_000;
const defaultIdleSeconds = 604_800;

function validSeconds(value: number) {
  return Number.isInteger(value) && value >= minSeconds && value <= maxSeconds;
}

function duration(seconds: number, locale: string) {
  const [size, unit] =
    (
      [
        [86_400, "day"],
        [3_600, "hour"],
        [60, "minute"],
      ] as const
    ).find(([size]) => seconds % size === 0) ?? ([1, "second"] as const);
  return new Intl.NumberFormat(locale, { style: "unit", unit, unitDisplay: "long" }).format(
    seconds / size,
  );
}

export function ApplicationSessions({
  projectId,
  applicationId,
}: {
  readonly projectId: string;
  readonly applicationId: string;
}) {
  const t = useControlT();
  const queryKey = keys.resource(projectId, "application", applicationId, "session-policy");
  const params = appParams(projectId, applicationId);
  const query = useRead(queryKey, (api, signal) => read(api.GET(route, { params, signal })));
  return (
    <Section title={t("sessionPolicyTitle")} description={t("sessionPolicyHelp")}>
      <Resource request={query}>
        {query.data && (
          <SessionPolicyEditor
            key={`${projectId}:${applicationId}`}
            initial={query.data}
            params={params}
            queryKey={queryKey}
          />
        )}
      </Resource>
    </Section>
  );
}

type Policy = Schema<"ApplicationSessionPolicy">;
type PolicyParams = ReturnType<typeof appParams>;

function SessionPolicyEditor({
  initial,
  params,
  queryKey,
}: {
  readonly initial: Policy;
  readonly params: PolicyParams;
  readonly queryKey: ReturnType<typeof keys.resource>;
}) {
  const { api, queries } = useUnlocked();
  // A background query can update the cache; only an explicit action replaces the edit basis.
  const [editor, setEditor] = useState({ policy: initial, version: 0 });
  const accept = async (policy: Policy) => {
    await queries.cancelQueries({ queryKey, exact: true });
    queries.setQueryData(queryKey, policy);
    setEditor((current) => ({ policy, version: current.version + 1 }));
  };
  return (
    <SessionPolicyForm
      key={editor.version}
      initial={editor.policy}
      params={params}
      onSaved={accept}
      reload={async () => {
        await accept(await read(api.GET(route, { params })));
      }}
    />
  );
}

function SessionPolicyForm({
  initial,
  params,
  reload,
  onSaved,
}: {
  readonly initial: Policy;
  readonly params: PolicyParams;
  readonly reload: () => Promise<void>;
  readonly onSaved: (policy: Policy) => Promise<void>;
}) {
  const t = useControlT();
  const { locale } = useLocale();
  const { api } = useUnlocked();
  const command = useCommand();
  const toast = useToast();
  const [enabled, setEnabled] = useState(initial.idle_window_seconds != null);
  const [idle, setIdle] = useState(String(initial.idle_window_seconds ?? defaultIdleSeconds));
  const [limit, setLimit] = useState(
    initial.unbounded
      ? "unbounded"
      : initial.absolute_lifetime_seconds == null
        ? "project"
        : "custom",
  );
  const [custom, setCustom] = useState(
    String(
      initial.absolute_lifetime_seconds ?? Math.min(initial.project_lifetime_seconds, maxSeconds),
    ),
  );
  const [conflict, setConflict] = useState(false);
  const idleSeconds = enabled ? Number(idle) : null;
  const customSeconds = enabled && limit === "custom" ? Number(custom) : null;
  const unbounded = enabled && limit === "unbounded";
  const total = unbounded ? null : (customSeconds ?? initial.project_lifetime_seconds);
  const invalid =
    (idleSeconds !== null && !validSeconds(idleSeconds)) ||
    (customSeconds !== null && (!validSeconds(customSeconds) || customSeconds < Number(idle)));
  const dirty =
    idleSeconds !== (initial.idle_window_seconds ?? null) ||
    customSeconds !== (initial.absolute_lifetime_seconds ?? null) ||
    unbounded !== initial.unbounded;
  useUnsavedChanges(dirty);

  return (
    <form
      className="grid max-w-xl gap-4"
      onSubmit={(event) => {
        event.preventDefault();
        if (invalid || !dirty || conflict) return;
        void command.run(async () => {
          let saved: Policy;
          try {
            saved = await read(
              api.PUT(route, {
                params,
                body: {
                  expected_revision: initial.revision,
                  idle_window_seconds: idleSeconds,
                  absolute_lifetime_seconds: customSeconds,
                  unbounded,
                },
              }),
            );
          } catch (error) {
            if (!(error instanceof ControlRequestError) || error.status !== 409) throw error;
            setConflict(true);
            return;
          }
          await onSaved(saved);
          toast("changeSaved");
        });
      }}
    >
      <fieldset disabled={command.busy || conflict} className="grid min-w-0 gap-4">
        <Switch checked={enabled} onCheckedChange={setEnabled} disabled={command.busy || conflict}>
          {t("sessionPolicyEnable")}
        </Switch>
        {enabled && (
          <>
            <Field
              label={t("sessionPolicyIdle")}
              description={validSeconds(Number(idle)) ? duration(Number(idle), locale) : undefined}
            >
              {(input) => (
                <Input
                  {...input}
                  type="number"
                  min={minSeconds}
                  max={maxSeconds}
                  step={1}
                  required
                  value={idle}
                  onChange={(event) => {
                    setIdle(event.target.value);
                  }}
                />
              )}
            </Field>
            <Field label={t("sessionPolicyLimit")}>
              {(input) => (
                <Select
                  {...input}
                  disabled={command.busy || conflict}
                  value={limit}
                  options={[
                    {
                      value: "project",
                      label: t("sessionPolicyProjectLimit", {
                        duration: duration(initial.project_lifetime_seconds, locale),
                      }),
                    },
                    { value: "custom", label: t("sessionPolicyCustomLimit") },
                    { value: "unbounded", label: t("sessionPolicyNoLimit") },
                  ]}
                  onValueChange={setLimit}
                />
              )}
            </Field>
            {limit === "custom" && (
              <Field
                label={t("sessionPolicyCustomSeconds")}
                description={
                  validSeconds(Number(custom)) ? duration(Number(custom), locale) : undefined
                }
                {...(custom !== "" && Number(custom) < Number(idle)
                  ? { error: t("sessionPolicyLimitTooShort") }
                  : {})}
              >
                {(input) => (
                  <Input
                    {...input}
                    type="number"
                    min={Math.max(minSeconds, Number(idle))}
                    max={maxSeconds}
                    step={1}
                    required
                    value={custom}
                    onChange={(event) => {
                      setCustom(event.target.value);
                    }}
                  />
                )}
              </Field>
            )}
          </>
        )}
      </fieldset>
      {!invalid && (
        <div className="grid gap-2 text-sm text-owl-muted" aria-live="polite">
          <p>
            {total === null
              ? t("sessionPolicyUnboundedEffect")
              : t(enabled ? "sessionPolicyCappedEffect" : "sessionPolicyFixedEffect", {
                  duration: duration(total, locale),
                })}
          </p>
          {idleSeconds !== null && total !== null && total <= idleSeconds && (
            <InlineAlert tone="warning">{t("sessionPolicyNoRoom")}</InlineAlert>
          )}
        </div>
      )}
      {dirty && <p className="text-sm text-owl-muted">{t("sessionPolicyImpact")}</p>}
      <CommandError error={command.error} />
      {conflict ? (
        <>
          <InlineAlert tone="warning">{t("sessionPolicyConflict")}</InlineAlert>
          <Button
            className="justify-self-start"
            busy={command.busy}
            onClick={() => void command.run(reload)}
          >
            {t("presentationReload")}
          </Button>
        </>
      ) : (
        <Button
          type="submit"
          variant="primary"
          className="justify-self-start"
          busy={command.busy}
          disabled={!dirty || invalid}
        >
          {t("sessionPolicySave")}
        </Button>
      )}
    </form>
  );
}
