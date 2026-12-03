import { useControlT } from "../../i18n";
import type { ControlMessageKey, ControlT } from "../../i18n";
import { formText } from "../../components/formText";
import { useState } from "react";

import {
  Button,
  CopyValue,
  DataTable,
  Field,
  InlineAlert,
  Input,
  ModalDialog,
  Section,
  Select,
  SpecList,
  Timestamp,
} from "../../../shared/ui";
import { IdempotencyAttempt, OneTimeAttempt, read, write } from "../../api/client";
import { ControlRequestError } from "../../api/errors";
import type { Schema } from "../../api/client";
import { intentPath, intentsPath, projectParams } from "../../api/paths";
import { cursorQuery, keys, usePages, useRead } from "../../api/queries";
import { useUnlocked } from "../../app/ControlSessionProvider";
import { DecisionDialog, OneTimeCommandError, useCommand } from "../../components/Command";
import { LoadMore, NoRows, Resource, ResourceStatus } from "../../components/Resources";
import { useSecretReveal } from "../../components/SecretRevealDialog";
import { useIdentities } from "./UserRecords";
import type { UserScope } from "./UserRecords";

type Intent = Schema<"IdentityMutationIntent">;

const mutationKinds = {
  link: "mutationLink",
  unlink: "mutationUnlink",
  merge: "mutationMerge",
} as const satisfies Record<Intent["kind"], ControlMessageKey>;

function confirmationSummary(t: ControlT, intent: Intent): string {
  switch (intent.kind) {
    case "link":
      return t("linkIdentitySummary", { userId: intent.user_id });
    case "unlink":
      return t("unlinkIdentitySummary", {
        identityId: intent.identity_id ?? "—",
        userId: intent.user_id,
      });
    case "merge":
      return t("mergeUserSummary", { source: intent.other_user_id ?? "—", target: intent.user_id });
  }
}
export function IdentityMutations(scope: UserScope) {
  const t = useControlT();
  const { projectId, userId } = scope;
  const { api, queries } = useUnlocked();
  const params = projectParams(projectId);
  const key = keys.resource(projectId, "user", userId, "intents");
  const list = usePages(
    key,
    (client, signal, cursor) =>
      read(
        client.GET(intentsPath, {
          signal,
          params: { ...params, query: { ...cursorQuery(cursor), user_id: userId } },
        }),
      ),
    true,
    true,
  );
  const [create, setCreate] = useState(false);
  const [inspect, setInspect] = useState<string | null>(null);
  const [decision, setDecision] = useState<{
    readonly intent: Intent;
    readonly action: "confirm" | "cancel";
  } | null>(null);
  const reveal = useSecretReveal();
  const [creationAttempt] = useState(() => new OneTimeAttempt());
  return (
    <Section
      title={t("identityMutations")}
      description={t("identityMutationHelp")}
      actions={
        <Button
          variant="primary"
          onClick={() => {
            setCreate(true);
          }}
        >
          {t("createIntent")}
        </Button>
      }
    >
      <Resource request={list}>
        {list.items.length === 0 ? (
          <NoRows label={t("identityIntentRows")} />
        ) : (
          <DataTable<Intent>
            label={t("identityIntents")}
            rows={list.items}
            rowKey={(intent) => intent.id}
            columns={[
              {
                id: "kind",
                header: t("kind"),
                rowHeader: true,
                cell: (intent) => (
                  <Button
                    variant="quiet"
                    size="sm"
                    onClick={() => {
                      setInspect(intent.id);
                    }}
                  >
                    {t(mutationKinds[intent.kind])}
                  </Button>
                ),
              },
              {
                id: "status",
                header: t("status"),
                cell: (intent) => <ResourceStatus value={intent.status} />,
              },
              {
                id: "ready",
                header: t("hostedReady"),
                cell: (intent) => <Timestamp value={intent.ready_at} />,
              },
              {
                id: "expires",
                header: t("expires"),
                cell: (intent) => <Timestamp value={intent.expires_at} />,
              },
              {
                id: "actions",
                header: t("actions"),
                cell: (intent) =>
                  intent.status === "pending" && (
                    <div className="flex flex-wrap gap-1">
                      <Button
                        size="sm"
                        onClick={() => {
                          setDecision({ intent, action: "cancel" });
                        }}
                      >
                        {t("cancel")}
                      </Button>
                      <Button
                        size="sm"
                        variant="primary"
                        disabled={
                          intent.ready_at == null || Date.parse(intent.expires_at) <= Date.now()
                        }
                        onClick={() => {
                          setDecision({ intent, action: "confirm" });
                        }}
                      >
                        {t("controlConfirm")}
                      </Button>
                    </div>
                  ),
              },
            ]}
          />
        )}
        <div className="flex gap-2">
          <LoadMore page={list} />
          <Button
            className="mt-3"
            size="sm"
            onClick={() => {
              void list.refetch();
            }}
          >
            {t("refreshIntents")}
          </Button>
        </div>
      </Resource>
      {create && (
        <CreateIntent
          attempt={creationAttempt}
          {...scope}
          onClose={() => {
            setCreate(false);
          }}
          onCreated={(url) => {
            setCreate(false);
            reveal.show(
              {
                title: "copyHostedProofLink",
                acknowledgement: "acknowledgeHostedLink",
                label: "hostedUrl",
                description: "hostedLinkHelp",
              },
              url,
            );
          }}
        />
      )}
      {reveal.dialog}
      {inspect !== null && (
        <IntentDetails
          projectId={projectId}
          id={inspect}
          onClose={() => {
            setInspect(null);
          }}
        />
      )}
      {decision !== null && (
        <DecisionDialog
          decision={{
            title:
              decision.action === "confirm" ? "confirmMutationQuestion" : "cancelMutationQuestion",
            label: decision.action === "confirm" ? "confirmMutation" : "cancelIntent",
            destructive: true,
            description: (t) =>
              decision.action === "confirm"
                ? confirmationSummary(t, decision.intent)
                : t("cancelIntentHelp"),
            action: async () => {
              try {
                await write(
                  api.POST(`${intentPath}/${decision.action}`, {
                    params: { path: { ...params.path, intent_id: decision.intent.id } },
                    headers: new IdempotencyAttempt().headers,
                  }),
                );
                await queries.invalidateQueries({ queryKey: keys.project(projectId) });
              } catch (error) {
                if (error instanceof ControlRequestError && error.status === 409)
                  await list.refetch();
                throw error;
              }
            },
          }}
          onClose={() => {
            setDecision(null);
          }}
        />
      )}
    </Section>
  );
}

function IntentDetails({
  projectId,
  id,
  onClose,
}: {
  readonly projectId: string;
  readonly id: string;
  readonly onClose: () => void;
}) {
  const t = useControlT();
  const detail = useRead(keys.resource(projectId, "identity-intent", id), (api, signal) =>
    read(
      api.GET(intentPath, { signal, params: { path: { project_id: projectId, intent_id: id } } }),
    ),
  );
  return (
    <ModalDialog open title={t("identityMutationDetails")} onClose={onClose}>
      <Resource request={detail}>
        {detail.data && (
          <SpecList
            rows={[
              { id: "id", term: t("intentId"), value: <CopyValue value={detail.data.id} /> },
              { id: "kind", term: t("kind"), value: t(mutationKinds[detail.data.kind]) },
              {
                id: "status",
                term: t("status"),
                value: <ResourceStatus value={detail.data.status} />,
              },
              { id: "user", term: t("userId"), value: detail.data.user_id },
              { id: "other", term: t("otherUserId"), value: detail.data.other_user_id ?? "—" },
              { id: "identity", term: t("identityId"), value: detail.data.identity_id ?? "—" },
            ]}
          />
        )}
      </Resource>
    </ModalDialog>
  );
}

function CreateIntent({
  attempt,
  projectId,
  userId,
  onClose,
  onCreated,
}: UserScope & {
  readonly attempt: OneTimeAttempt;
  readonly onClose: () => void;
  readonly onCreated: (url: string) => void;
}) {
  const t = useControlT();
  const { api, queries } = useUnlocked();
  const identities = useIdentities({ projectId, userId });
  const [kind, setKind] = useState<Schema<"MutationKind">>("link");
  const command = useCommand();
  return (
    <ModalDialog
      open
      title={t("createMutationIntent")}
      dismissible={!command.busy}
      onClose={onClose}
    >
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          const fields = new FormData(event.currentTarget);
          const target = formText(fields, "identity");
          const other = formText(fields, "other").trim();
          if ((kind === "unlink" && !target) || (kind === "merge" && (!other || other === userId)))
            return;
          const body = {
            kind,
            user_id: userId,
            ...(kind === "unlink" ? { identity_id: target } : {}),
            ...(kind === "merge" ? { other_user_id: other } : {}),
          };
          void command.run(async () => {
            const { hosted_url } = await attempt.run(body, (headers) =>
              api.POST(intentsPath, {
                params: projectParams(projectId),
                headers,
                body,
              }),
            );
            onCreated(hosted_url);
            await queries.invalidateQueries({
              queryKey: keys.resource(projectId, "user", userId, "intents"),
            });
          });
        }}
      >
        <Field label={t("mutationKind")}>
          {(field) => (
            <Select
              {...field}
              value={kind}
              onChange={(event) => {
                const value = event.target.value;
                if (value === "link" || value === "unlink" || value === "merge") setKind(value);
              }}
            >
              <option value="link">{t("linkIdentity")}</option>
              <option value="unlink">{t("unlinkIdentity")}</option>
              <option value="merge">{t("mergeUsers")}</option>
            </Select>
          )}
        </Field>
        {kind === "unlink" && (
          <Resource request={identities}>
            <Field label={t("identityToUnlink")}>
              {(field) => (
                <Select {...field} name="identity" required defaultValue="">
                  <option value="">{t("selectIdentity")}</option>
                  {identities.items.map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.kind === "email"
                        ? t("emailKind")
                        : item.kind === "oidc"
                          ? "OpenID Connect"
                          : "GitHub"}
                      : {item.subject}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
            <LoadMore page={identities} />
          </Resource>
        )}
        {kind === "merge" && (
          <Field label={t("otherUserId")} description={t("mergeUserHelp")}>
            {(field) => <Input {...field} name="other" required autoComplete="off" />}
          </Field>
        )}
        <InlineAlert>{t("intentPendingHelp")}</InlineAlert>
        <OneTimeCommandError error={command.error} attempt={attempt} onReset={command.clearError} />
        <div className="flex justify-end gap-2">
          <Button disabled={command.busy} onClick={onClose}>
            {t("cancel")}
          </Button>
          <Button type="submit" variant="primary" busy={command.busy}>
            {t("createIntent")}
          </Button>
        </div>
      </form>
    </ModalDialog>
  );
}
