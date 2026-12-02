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
}: FormProps & { readonly initial?: SmtpConfiguration }) {
  const { api, queries } = useUnlocked();
  const password = useRef<HTMLInputElement>(null);
  const command = useCommand();
  const [attempt] = useState(() => new IdempotencyAttempt());
  const [validation, setValidation] = useState<string | null>(null);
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
      title={initial === undefined ? "Create SMTP configuration" : "Edit SMTP configuration"}
      onClose={close}
    >
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          const fields = new FormData(event.currentTarget);
          const text = (name: string) => formText(fields, name).trim();
          const username = text("username");
          const secret = password.current?.value ?? "";
          clear();
          if (
            (username === "" && secret !== "") ||
            (username !== "" && username !== initial?.username && secret === "")
          ) {
            setValidation(
              "Enter both a username and a password for new SMTP credentials, or leave both blank for unauthenticated SMTP.",
            );
            return;
          }
          setValidation(null);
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
            await smtpApi(api, projectId).save(body, attempt, initial?.id);
            await queries.invalidateQueries({ queryKey: smtpKey(projectId) });
            onClose();
          }, "SMTP configuration saved as draft");
        }}
      >
        {initial?.status === "active" && (
          <InlineAlert tone="warning">
            Editing returns this configuration to draft. Test and activate it again before relying
            on it for email delivery.
          </InlineAlert>
        )}
        <Field label="Name">
          {(field) => <Input {...field} name="name" required defaultValue={initial?.name} />}
        </Field>
        <Field label="SMTP host">
          {(field) => (
            <Input {...field} name="host" required defaultValue={initial?.host} maxLength={253} />
          )}
        </Field>
        <div className="grid grid-cols-2 gap-4">
          <Field label="Port">
            {(field) => (
              <Input
                {...field}
                name="port"
                type="number"
                min={1}
                max={65535}
                required
                defaultValue={initial?.port ?? 465}
              />
            )}
          </Field>
          <Field label="TLS mode">
            {(field) => (
              <Select {...field} name="tls" defaultValue={initial?.tls_mode ?? "implicit_tls"}>
                <option value="implicit_tls">Implicit TLS</option>
                <option value="starttls">STARTTLS</option>
              </Select>
            )}
          </Field>
        </div>
        <Field label="Sender address">
          {(field) => (
            <Input
              {...field}
              name="sender"
              type="email"
              required
              defaultValue={initial?.sender_address}
            />
          )}
        </Field>
        <Field label="Username" optional>
          {(field) => (
            <Input
              {...field}
              name="username"
              defaultValue={initial?.username ?? ""}
              autoComplete="off"
            />
          )}
        </Field>
        <Field
          label="SMTP password"
          optional
          description="Leave blank to keep the stored password when the username is unchanged. Clearing the username removes SMTP authentication."
        >
          {(field) => <PasswordInput {...field} ref={password} autoComplete="new-password" />}
        </Field>
        <CommandError error={validation ?? command.error} />
        <div className="flex justify-end gap-2">
          <Button disabled={command.busy} onClick={close}>
            Cancel
          </Button>
          <Button variant="primary" type="submit" busy={command.busy}>
            Save configuration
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
  const { api, queries } = useUnlocked();
  const command = useCommand();
  const [status, setStatus] = useState<SmtpConfiguration["last_test_status"]>(null);
  return (
    <ModalDialog open title="Send a test email" dismissible={!command.busy} onClose={onClose}>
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
        <Field label="Recipient">
          {(field) => <Input {...field} name="recipient" type="email" required />}
        </Field>
        {status != null && (
          <InlineAlert tone={status === "succeeded" ? "success" : "danger"} title="Test result">
            <ResourceStatus value={status} />
          </InlineAlert>
        )}
        <CommandError error={command.error} />
        <div className="flex justify-end gap-2">
          <Button disabled={command.busy} onClick={onClose}>
            Close
          </Button>
          <Button variant="primary" busy={command.busy} type="submit">
            Send test
          </Button>
        </div>
      </form>
    </ModalDialog>
  );
}
