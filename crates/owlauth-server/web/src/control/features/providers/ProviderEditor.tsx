import { formText } from "../../components/formText";
import { useRef, useState } from "react";
import { useForm } from "react-hook-form";

import {
  Button,
  Field,
  InlineAlert,
  Input,
  ModalDialog,
  PasswordInput,
  Select,
  SideSheet,
  Textarea,
} from "../../../shared/ui";
import { IdempotencyAttempt, read, write } from "../../api/client";
import type { Schema } from "../../api/client";
import { projectParams, providerPath, providersPath } from "../../api/paths";
import { keys } from "../../api/queries";
import { useUnlocked } from "../../app/ControlSessionProvider";
import { CommandError, useCommand } from "../../components/Command";

export type Provider = Schema<"Provider">;
interface Props {
  readonly projectId: string;
  readonly onClose: () => void;
  readonly provider?: Provider;
}
interface Values {
  readonly displayName: string;
  readonly kind: Schema<"ProviderKind">;
  readonly issuer: string;
  readonly key: string;
  readonly clientId: string;
  readonly scopes: string;
}

const providerDefaults = {
  oidc: { issuer: "", scopes: "openid\nprofile\nemail" },
  // This is form data sent to Control, not a browser request target.
  github: { issuer: new URL("https:github.com").origin, scopes: "read:user\nuser:email" },
};

export function ProviderEditor({ projectId, provider, onClose }: Props) {
  const { api, queries } = useUnlocked();
  const [attempt] = useState(() => new IdempotencyAttempt());
  const [preflightResult, setPreflightResult] = useState<Schema<"ProviderPreflightResult"> | null>(
    null,
  );
  const secret = useRef<HTMLInputElement>(null);
  const command = useCommand();
  const preflight = useCommand();
  const { register, handleSubmit, getValues, setValue } = useForm<Values>({
    defaultValues: {
      displayName: provider?.display_name ?? "",
      kind: provider?.kind ?? "oidc",
      issuer: provider?.issuer ?? providerDefaults.oidc.issuer,
      key: provider?.key ?? "",
      clientId: provider?.client_id ?? "",
      scopes: provider?.scopes.join("\n") ?? providerDefaults.oidc.scopes,
    },
  });
  const kindField = register("kind");
  const issuerField = register("issuer", {
    onChange: () => {
      setPreflightResult(null);
    },
  });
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
    const issuer = getValues("issuer").trim();
    setPreflightResult(null);
    void preflight.run(async () => {
      const result = await read(
        api.POST(`${providersPath}/preflight`, {
          params: projectParams(projectId),
          body: { issuer, kind: getValues("kind") },
        }),
      );
      setPreflightResult(result);
    });
  };
  return (
    <SideSheet
      open
      side="right"
      title={provider === undefined ? "Create provider" : "Edit provider"}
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
                    body: { display_name, scopes, expected_revision: provider.revision },
                  }),
                );
              } else {
                await write(
                  api.POST(providersPath, {
                    headers: attempt.headers,
                    params: projectParams(projectId),
                    body: {
                      display_name,
                      scopes,
                      kind: values.kind,
                      issuer: values.issuer.trim(),
                      key: values.key.trim(),
                      client_id: values.clientId.trim(),
                      client_secret: clientSecret,
                    },
                  }),
                );
              }
              await queries.invalidateQueries({ queryKey: keys.project(projectId) });
              onClose();
            }, "Provider saved");
          })(event);
        }}
      >
        <Field label="Display name">
          {(field) => <Input {...field} {...register("displayName")} required />}
        </Field>
        <Field label="Provider kind">
          {(field) => (
            <Select
              {...field}
              {...kindField}
              disabled={provider !== undefined || preflight.busy}
              onChange={(event) => {
                const kind = event.currentTarget.value === "github" ? "github" : "oidc";
                const previous = providerDefaults[getValues("kind")];
                for (const fieldName of ["issuer", "scopes"] as const) {
                  if (getValues(fieldName) === previous[fieldName]) {
                    setValue(fieldName, providerDefaults[kind][fieldName]);
                  }
                }
                setPreflightResult(null);
                void kindField.onChange(event);
              }}
            >
              <option value="oidc">OpenID Connect</option>
              <option value="github">GitHub</option>
            </Select>
          )}
        </Field>
        <Field label="Issuer URL">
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
        <div>
          <Button variant="secondary" size="sm" busy={preflight.busy} onClick={check}>
            Preflight check
          </Button>
          <p className="mt-1 text-sm text-owl-muted">
            Checks issuer discovery and egress policy for OpenID Connect, or endpoint egress for
            GitHub. It does not validate client credentials.
          </p>
        </div>
        {preflightResult !== null && (
          <InlineAlert tone={preflightResult.allowed ? "success" : "warning"}>
            {preflightResult.allowed
              ? "The issuer and egress checks passed."
              : "The issuer or egress checks did not pass."}{" "}
            Issuer: <code>{preflightResult.issuer}</code>
          </InlineAlert>
        )}
        <CommandError error={preflight.error} />
        {provider === undefined && (
          <>
            <Field
              label="Provider key"
              description="Internal slug (letters, digits, hyphens, underscores)."
            >
              {(field) => (
                <Input
                  {...field}
                  {...register("key")}
                  required
                  pattern="[A-Za-z0-9_\-]+"
                  maxLength={64}
                />
              )}
            </Field>
            <Field label="Client ID">
              {(field) => (
                <Input {...field} {...register("clientId")} required autoComplete="off" />
              )}
            </Field>
            <Field label="Client secret">
              {(field) => (
                <PasswordInput {...field} ref={secret} required autoComplete="new-password" />
              )}
            </Field>
          </>
        )}
        <Field
          label="Scopes"
          description="Enter one scope per line, or separate scopes with spaces."
        >
          {(field) => <Textarea {...field} {...register("scopes")} />}
        </Field>
        <CommandError error={command.error} />
        <div className="flex justify-end gap-2">
          <Button disabled={command.busy} onClick={close}>
            Cancel
          </Button>
          <Button variant="primary" type="submit" busy={command.busy}>
            Save provider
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
    <ModalDialog open title="Replace provider secret" dismissible={!command.busy} onClose={close}>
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
          }, "Provider credentials replaced");
        }}
      >
        <Field label="Client ID">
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
        <Field label="New client secret">
          {(field) => (
            <PasswordInput {...field} ref={secret} required autoComplete="new-password" />
          )}
        </Field>
        <CommandError error={command.error} />
        <div className="flex justify-end gap-2">
          <Button disabled={command.busy} onClick={close}>
            Cancel
          </Button>
          <Button type="submit" variant="primary" busy={command.busy}>
            Replace credentials
          </Button>
        </div>
      </form>
    </ModalDialog>
  );
}
