import { useControlT } from "../../i18n";
import { formText } from "../../components/formText";
import { useRef, useState } from "react";

import {
  Button,
  Field,
  InlineAlert,
  Input,
  ModalDialog,
  PasswordInput,
  Select,
  SideSheet,
} from "../../../shared/ui";
import { IdempotencyAttempt } from "../../api/client";
import { useUnlocked } from "../../app/ControlSessionProvider";
import { CommandError, useCommand } from "../../components/Command";
import { ResourceStatus } from "../../components/Resources";
import { smtpApi, smtpKey } from "./smtpApi";
import type { SmtpConfiguration, SmtpInput } from "./smtpApi";

interface FormProps {
  readonly projectId?: string | undefined;
  readonly onClose: () => void;
}
export function SmtpEditor({
  projectId,
  initial,
  onClose,
  onSaved,
}: FormProps & {
  readonly initial?: SmtpConfiguration;
  readonly onSaved?: (config: SmtpConfiguration) => void;
}) {
  const t = useControlT();
  const { api, queries } = useUnlocked();
  const password = useRef<HTMLInputElement>(null);
  const portTouched = useRef(initial !== undefined);
  const [port, setPort] = useState(String(initial?.port ?? 465));
  const command = useCommand();
  const [attempt] = useState(() => new IdempotencyAttempt());
  const [invalidCredentials, setInvalidCredentials] = useState(false);
  const clear = () => {
    if (password.current !== null) password.current.value = "";
  };
  const close = () => {
    if (!command.busy) {
      clear();
      onClose();
    }
  };
  return (
    <SideSheet
      open
      side="right"
      title={initial === undefined ? t("createSmtpConfiguration") : t("editSmtpConfiguration")}
      onClose={close}
      dismissible={!command.busy}
    >
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          const fields = new FormData(event.currentTarget);
          const text = (name: string) => formText(fields, name).trim();
          const username = text("username");
          const secret = password.current?.value ?? "";
          if (
            (username === "" && secret !== "") ||
            (username !== "" && username !== initial?.username && secret === "")
          ) {
            setInvalidCredentials(true);
            return;
          }
          setInvalidCredentials(false);
          const body: SmtpInput = {
            name: text("name"),
            host: text("host"),
            port: Number(text("port")),
            sender_address: text("sender"),
            tls_mode: text("tls") === "starttls" ? "starttls" : "implicit_tls",
            username: username || null,
            ...(secret === "" ? {} : { password: secret }),
            ...(initial === undefined ? {} : { expected_revision: initial.revision }),
          };
          void command.run(async () => {
            const saved = await smtpApi(api, projectId).save(body, attempt, initial?.id);
            clear();
            onSaved?.(saved);
            await queries.invalidateQueries({ queryKey: smtpKey(projectId) });
            onClose();
          }, "smtpDraftSaved");
        }}
      >
        {initial?.status === "active" && (
          <InlineAlert tone="warning">{t("editSmtpWarning")}</InlineAlert>
        )}
        <Field label={t("name")}>
          {(field) => (
            <Input
              {...field}
              name="name"
              required
              defaultValue={initial?.name}
              placeholder="Production email"
            />
          )}
        </Field>
        <Field label={t("smtpHost")}>
          {(field) => (
            <Input
              {...field}
              name="host"
              placeholder="smtp.example.com"
              required
              defaultValue={initial?.host}
              maxLength={253}
            />
          )}
        </Field>
        <div className="grid grid-cols-2 gap-4">
          <Field label={t("port")}>
            {(field) => (
              <Input
                {...field}
                name="port"
                type="number"
                min={1}
                max={65535}
                required
                value={port}
                onChange={(event) => {
                  portTouched.current = true;
                  setPort(event.target.value);
                }}
              />
            )}
          </Field>
          <Field label={t("tlsMode")}>
            {(field) => (
              <Select
                {...field}
                name="tls"
                defaultValue={initial?.tls_mode ?? "implicit_tls"}
                onValueChange={(value) => {
                  if (!portTouched.current) setPort(value === "starttls" ? "587" : "465");
                }}
                options={[
                  { value: "implicit_tls", label: t("implicitTls") },
                  { value: "starttls", label: "STARTTLS" },
                ]}
              />
            )}
          </Field>
        </div>
        <Field label={t("senderAddress")}>
          {(field) => (
            <Input
              {...field}
              name="sender"
              placeholder="auth@example.com"
              type="email"
              required
              defaultValue={initial?.sender_address}
            />
          )}
        </Field>
        <Field label={t("username")} optional>
          {(field) => (
            <Input
              {...field}
              name="username"
              placeholder="auth@example.com"
              defaultValue={initial?.username ?? ""}
              autoComplete="off"
            />
          )}
        </Field>
        <Field label={t("smtpPassword")} optional description={t("smtpPasswordHelp")}>
          {(field) => <PasswordInput {...field} ref={password} autoComplete="new-password" />}
        </Field>
        <CommandError error={invalidCredentials ? "smtpCredentialsValidation" : command.error} />
        <div className="flex justify-end gap-2">
          <Button disabled={command.busy} onClick={close}>
            {t("cancel")}
          </Button>
          <Button variant="primary" type="submit" busy={command.busy}>
            {t("saveConfiguration")}
          </Button>
        </div>
      </form>
    </SideSheet>
  );
}

export function SmtpTestDialog({
  projectId,
  config,
  onClose,
}: FormProps & { readonly config: SmtpConfiguration }) {
  const t = useControlT();
  const { api, queries } = useUnlocked();
  const command = useCommand();
  const [status, setStatus] = useState<SmtpConfiguration["last_test_status"]>(null);
  return (
    <ModalDialog open title={t("sendTestEmail")} dismissible={!command.busy} onClose={onClose}>
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          const recipient = formText(new FormData(event.currentTarget), "recipient").trim();
          setStatus(null);
          void command.run(async () => {
            const result = await smtpApi(api, projectId).test(config, recipient);
            setStatus(result.last_test_status);
            await queries.invalidateQueries({ queryKey: smtpKey(projectId) });
          });
        }}
      >
        <Field label={t("recipient")}>
          {(field) => (
            <Input
              {...field}
              name="recipient"
              placeholder="you@example.com"
              type="email"
              required
            />
          )}
        </Field>
        {status != null && (
          <InlineAlert tone={status === "succeeded" ? "success" : "danger"} title={t("testResult")}>
            <ResourceStatus value={status} />
          </InlineAlert>
        )}
        <CommandError error={command.error} />
        <div className="flex justify-end gap-2">
          <Button disabled={command.busy} onClick={onClose}>
            {t("close")}
          </Button>
          <Button variant="primary" busy={command.busy} type="submit">
            {t("sendTest")}
          </Button>
        </div>
      </form>
    </ModalDialog>
  );
}
