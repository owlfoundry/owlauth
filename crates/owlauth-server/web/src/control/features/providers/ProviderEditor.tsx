import { useControlT } from "../../i18n";
import { formText } from "../../components/formText";
import { useRef, useState } from "react";
import { Controller, useForm, useWatch } from "react-hook-form";

import {
  Button,
  Field,
  Input,
  ModalDialog,
  PasswordInput,
  CopyValue,
  Select,
  SideSheet,
  Textarea,
} from "../../../shared/ui";
import { IdempotencyAttempt, read, write } from "../../api/client";
import type { Schema } from "../../api/client";
import { projectParams, providerPath, providersPath } from "../../api/paths";
import { keys, useProject } from "../../api/queries";
import { useUnlocked } from "../../app/ControlSessionProvider";
import { CommandError, useCommand } from "../../components/Command";

import { providerCallback } from "../../api/auth-urls";
import { DocsLink } from "../../components/DocsLink";
import { ProviderDiagnostics } from "./ProviderDiagnostics";

export type Preset = "google" | "github" | "oidc";

export type Provider = Schema<"Provider">;
interface Props {
  readonly projectId: string;
  readonly onClose: () => void;
  readonly provider?: Provider;
  readonly preset?: Preset;
  readonly onCreated?: (provider: Provider) => void;
}
interface Values {
  readonly displayName: string;
  readonly issuer: string;
  readonly key: string;
  readonly clientId: string;
  readonly scopes: string;
  readonly pkceMetadataPolicy: Schema<"PkceMetadataPolicy">;
  readonly tokenEndpointAuthMethod: Schema<"TokenEndpointAuthMethod">;
}

function oidcOptions(kind: Provider["kind"], values: Values) {
  if (kind !== "oidc") return {};
  return {
    pkce_metadata_policy: values.pkceMetadataPolicy,
    token_endpoint_auth_method: values.tokenEndpointAuthMethod,
  };
}

const providerDefaults = {
  oidc: { name: "", issuer: "", key: "", scopes: "openid\nemail\nprofile" },
  google: {
    name: "Google",
    issuer: new URL("https:accounts.google.com").origin,
    key: "google",
    scopes: "openid\nemail\nprofile",
  },
  github: {
    name: "GitHub",
    issuer: new URL("https:github.com").origin,
    key: "github",
    scopes: "read:user\nuser:email",
  },
};

export function ProviderEditor({
  projectId,
  provider,
  preset = "oidc",
  onCreated,
  onClose,
}: Props) {
  const t = useControlT();
  const { api, queries, system } = useUnlocked();
  const project = useProject(projectId);
  const [attempt] = useState(() => new IdempotencyAttempt());
  const [preflightResult, setPreflightResult] = useState<Schema<"ProviderPreflightResult"> | null>(
    null,
  );
  const secret = useRef<HTMLInputElement>(null);
  const command = useCommand();
  const preflight = useCommand();
  const defaults = providerDefaults[preset];
  const kind = provider?.kind ?? (preset === "github" ? "github" : "oidc");
  const advanced = provider === undefined && preset !== "oidc";
  const { register, handleSubmit, getValues, control } = useForm<Values>({
    defaultValues: {
      displayName: provider?.display_name ?? defaults.name,
      issuer: provider?.issuer ?? defaults.issuer,
      key: provider?.key ?? defaults.key,
      clientId: provider?.client_id ?? "",
      scopes: provider?.scopes.join("\n") ?? defaults.scopes,
      pkceMetadataPolicy: provider?.pkce_metadata_policy ?? "require_s256_metadata",
      tokenEndpointAuthMethod: provider?.token_endpoint_auth_method ?? "auto",
    },
  });
  const key = useWatch({ control, name: "key" });
  const issuerField = register("issuer", {
    onChange: () => {
      setPreflightResult(null);
    },
  });
  const preview =
    project.data === undefined
      ? null
      : providerCallback(system.auth_url, project.data.public_id, key);
  const name = preset === "oidc" ? t("customOidc") : defaults.name;
  const clear = () => {
    if (secret.current !== null) secret.current.value = "";
  };
  const close = () => {
    if (!command.busy) {
      clear();
      onClose();
    }
  };
  const check = () => {
    const values = getValues();
    const issuer = values.issuer.trim();
    setPreflightResult(null);
    void preflight.run(async () => {
      const result = await read(
        api.POST(`${providersPath}/preflight`, {
          params: projectParams(projectId),
          body: { issuer, kind, ...oidcOptions(kind, values) },
        }),
      );
      setPreflightResult(result);
    });
  };
  const displayName = (
    <Field label={t("displayName")}>
      {(field) => <Input {...field} {...register("displayName")} required />}
    </Field>
  );
  const keyField = (
    <Field label={t("providerKey")} description={t("providerKeyCallbackHelp")}>
      {(field) => (
        <Input {...field} {...register("key")} required pattern="[A-Za-z0-9_\-]+" maxLength={64} />
      )}
    </Field>
  );
  const scopes = (
    <Field label={t("scopes")} description={t("scopesHelp")}>
      {(field) => <Textarea {...field} {...register("scopes")} />}
    </Field>
  );
  const checkPanel = (
    <div className="grid gap-2">
      <div>
        <Button variant="secondary" size="sm" busy={preflight.busy} onClick={check}>
          {t(advanced ? "testProviderEndpoints" : "preflightCheck")}
        </Button>
      </div>
      <p className="text-sm text-owl-muted">{t("preflightHelp")}</p>
      {preflightResult !== null && <ProviderDiagnostics result={preflightResult} />}
      <CommandError error={preflight.error} />
    </div>
  );
  const oidcFields = kind === "oidc" && (
    <>
      <Field label={t("oidcPkcePolicy")} description={t("oidcPkceHelp")}>
        {(props) => (
          <Controller
            name="pkceMetadataPolicy"
            control={control}
            render={({ field }) => (
              <Select
                {...props}
                value={field.value}
                disabled={preflight.busy}
                options={[
                  { value: "require_s256_metadata", label: t("oidcRequireS256") },
                  { value: "operator_verified_s256", label: t("oidcOperatorVerifiedS256") },
                ]}
                onValueChange={(value) => {
                  field.onChange(value);
                  setPreflightResult(null);
                }}
              />
            )}
          />
        )}
      </Field>
      <Field label={t("oidcTokenAuth")} description={t("oidcTokenAuthHelp")}>
        {(props) => (
          <Controller
            name="tokenEndpointAuthMethod"
            control={control}
            render={({ field }) => (
              <Select
                {...props}
                value={field.value}
                disabled={preflight.busy}
                options={[
                  { value: "auto", label: t("oidcTokenAuthAuto") },
                  { value: "client_secret_basic", label: "client_secret_basic" },
                  { value: "client_secret_post", label: "client_secret_post" },
                ]}
                onValueChange={(value) => {
                  field.onChange(value);
                  setPreflightResult(null);
                }}
              />
            )}
          />
        )}
      </Field>
    </>
  );
  return (
    <SideSheet
      open
      side="right"
      title={
        provider === undefined ? t("configureProvider", { provider: name }) : t("editProvider")
      }
      onClose={close}
    >
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          void handleSubmit((values) => {
            const clientSecret = secret.current?.value ?? "";
            clear();
            const display_name = values.displayName.trim();
            const scopes = values.scopes.split(/\s+/u).filter(Boolean);
            void command.run(async () => {
              if (provider !== undefined) {
                await write(
                  api.PATCH(providerPath, {
                    params: { path: { project_id: projectId, provider_id: provider.id } },
                    body: {
                      display_name,
                      scopes,
                      expected_revision: provider.revision,
                      ...oidcOptions(kind, values),
                    },
                  }),
                );
                await queries.invalidateQueries({ queryKey: keys.project(projectId) });
                onClose();
              } else {
                const created = await read(
                  api.POST(providersPath, {
                    headers: attempt.headers,
                    params: projectParams(projectId),
                    body: {
                      display_name,
                      scopes,
                      kind,
                      issuer: (advanced ? defaults.issuer : values.issuer).trim(),
                      key: values.key,
                      client_id: values.clientId.trim(),
                      client_secret: clientSecret,
                      ...oidcOptions(kind, values),
                    },
                  }),
                );
                await queries.invalidateQueries({ queryKey: keys.project(projectId) });
                onCreated?.(created);
              }
            }, "providerSaved");
          })(event);
        }}
      >
        {provider === undefined && (
          <div className="grid gap-2 rounded-md border border-owl-border bg-owl-canvas p-3">
            <p className="font-semibold">{t("callbackUri")}</p>
            {preview === null ? (
              <p className="text-sm text-owl-muted">{t("callbackPending")}</p>
            ) : (
              <CopyValue value={preview} label={t("copyCallbackUri", { provider: name })} />
            )}
            <ol className="list-decimal space-y-1 pl-5 text-sm text-owl-muted">
              <li>
                {t(
                  preset === "google"
                    ? "googleSetup"
                    : preset === "github"
                      ? "githubSetup"
                      : "oidcSetup",
                )}
              </li>
              <li>
                {t(
                  preset === "google"
                    ? "googleCallback"
                    : preset === "github"
                      ? "githubCallback"
                      : "oidcCallback",
                )}
              </li>
              <li>{t("enterProviderCredentials")}</li>
            </ol>
            <DocsLink topic={preset}>{t("providerSetupDocs")}</DocsLink>
          </div>
        )}
        {!advanced && (
          <>
            {displayName}
            <Field label={t("issuerUrl")}>
              {(field) => (
                <Input
                  {...field}
                  {...issuerField}
                  type="url"
                  required
                  readOnly={provider !== undefined || preflight.busy}
                />
              )}
            </Field>
            {checkPanel}
            {provider === undefined && keyField}
          </>
        )}
        {provider === undefined && (
          <>
            <Field label={t("clientId")}>
              {(field) => (
                <Input {...field} {...register("clientId")} required autoComplete="off" />
              )}
            </Field>
            <Field label={t("clientSecret")}>
              {(field) => (
                <PasswordInput {...field} ref={secret} required autoComplete="new-password" />
              )}
            </Field>
          </>
        )}
        {advanced ? (
          <details className="rounded-md border border-owl-border p-3">
            <summary className="cursor-pointer text-sm font-medium">
              {t("advancedSettings")}
            </summary>
            <div className="mt-3 grid gap-3">
              {displayName}
              {keyField}
              {scopes}
              {oidcFields}
              {checkPanel}
            </div>
          </details>
        ) : (
          <>
            {scopes}
            {kind === "oidc" && (
              <details className="rounded-md border border-owl-border p-3">
                <summary className="cursor-pointer text-sm font-medium">
                  {t("advancedSettings")}
                </summary>
                <div className="mt-3 grid gap-3">{oidcFields}</div>
              </details>
            )}
          </>
        )}
        <CommandError error={command.error} />
        <div className="flex justify-end gap-2">
          <Button disabled={command.busy} onClick={close}>
            {t("cancel")}
          </Button>
          <Button
            variant="primary"
            type="submit"
            busy={command.busy}
            disabled={provider === undefined && preview === null}
          >
            {t("saveProvider")}
          </Button>
        </div>
      </form>
    </SideSheet>
  );
}

export function ReplaceProviderSecret({
  projectId,
  provider,
  onClose,
}: Omit<Props, "provider"> & { readonly provider: Provider }) {
  const t = useControlT();
  const { api, queries } = useUnlocked();
  const secret = useRef<HTMLInputElement>(null);
  const command = useCommand();
  const [attempt] = useState(() => new IdempotencyAttempt());
  const clear = () => {
    if (secret.current !== null) secret.current.value = "";
  };
  const close = () => {
    clear();
    onClose();
  };
  return (
    <ModalDialog
      open
      title={t("replaceProviderSecret")}
      dismissible={!command.busy}
      onClose={close}
    >
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          const client_id = formText(new FormData(event.currentTarget), "client-id").trim();
          const client_secret = secret.current?.value ?? "";
          clear();
          void command.run(async () => {
            await write(
              api.POST(`${providerPath}/replace-secret`, {
                params: { path: { project_id: projectId, provider_id: provider.id } },
                headers: attempt.headers,
                body: { client_id, client_secret, expected_revision: provider.revision },
              }),
            );
            await queries.invalidateQueries({ queryKey: keys.resource(projectId, "providers") });
            close();
          }, "providerCredentialsReplaced");
        }}
      >
        <Field label={t("clientId")}>
          {(field) => (
            <Input
              {...field}
              name="client-id"
              defaultValue={provider.client_id}
              required
              autoComplete="off"
            />
          )}
        </Field>
        <Field label={t("newClientSecret")}>
          {(field) => (
            <PasswordInput {...field} ref={secret} required autoComplete="new-password" />
          )}
        </Field>
        <CommandError error={command.error} />
        <div className="flex justify-end gap-2">
          <Button disabled={command.busy} onClick={close}>
            {t("cancel")}
          </Button>
          <Button type="submit" variant="primary" busy={command.busy}>
            {t("replaceCredentials")}
          </Button>
        </div>
      </form>
    </ModalDialog>
  );
}
