import { useControlT } from "../i18n";
import { useRef, useState } from "react";

import { Button, Field, InlineAlert, Input, ModalDialog } from "../../shared/ui";
import { useSharedT } from "../../shared/i18n";
import { splitMessage } from "../../shared/i18n/messages";
import { controlErrorKey } from "../api/errors";
import type { ControlMessageKey, ControlT } from "../i18n";
import type { OneTimeAttempt } from "../api/client";
import { useToast } from "../app/ToastProvider";

/** Mutations deliberately bypass the query cache. Callers decide what safe data to refresh. */
export function useCommand() {
  const pending = useRef(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ControlMessageKey | null>(null);
  const toast = useToast();
  async function run(action: () => Promise<void>, success?: ControlMessageKey) {
    if (pending.current) return;
    pending.current = true;
    setBusy(true);
    setError(null);
    try {
      await action();
      if (success !== undefined) toast(success);
    } catch (cause) {
      setError(controlErrorKey(cause));
    } finally {
      pending.current = false;
      setBusy(false);
    }
  }
  return {
    busy,
    error,
    run,
    clearError: () => {
      setError(null);
    },
  };
}

export function CommandError({ error }: { readonly error: ControlMessageKey | null }) {
  const t = useControlT();
  return error === null ? null : <InlineAlert tone="danger">{t(error)}</InlineAlert>;
}

export function OneTimeCommandError({
  error,
  attempt,
  onReset,
}: {
  readonly error: ControlMessageKey | null;
  readonly attempt: OneTimeAttempt;
  readonly onReset: () => void;
}) {
  const t = useControlT();
  return (
    <>
      <CommandError error={error} />
      {error !== null && attempt.needsReview() && (
        <Button
          size="sm"
          onClick={() => {
            attempt.reset();
            onReset();
          }}
        >
          {t("startNewAttempt")}
        </Button>
      )}
    </>
  );
}

type DecisionMessage = ControlMessageKey | ((t: ControlT) => string);

function renderMessage(t: ControlT, message: DecisionMessage): string {
  return typeof message === "function" ? message(t) : t(message);
}

export interface Decision {
  readonly title: DecisionMessage;
  readonly description?: DecisionMessage;
  readonly label: ControlMessageKey;
  readonly destructive?: boolean;
  readonly exact?: string;
  readonly successMessage?: ControlMessageKey;
  readonly action: () => Promise<void>;
}

export function DecisionDialog({
  decision,
  onClose,
}: {
  readonly decision: Decision;
  readonly onClose: () => void;
}) {
  const t = useControlT();
  const shared = useSharedT();
  const [before, after] = splitMessage(shared("exactConfirmation"), "value");
  const command = useCommand();
  const [typed, setTyped] = useState("");
  return (
    <ModalDialog
      open
      size="sm"
      title={renderMessage(t, decision.title)}
      description={
        decision.description === undefined ? undefined : renderMessage(t, decision.description)
      }
      dismissible={!command.busy}
      onClose={onClose}
      actions={
        <>
          <Button disabled={command.busy} onClick={onClose}>
            {shared("cancel")}
          </Button>
          <Button
            variant={decision.destructive ? "danger" : "primary"}
            busy={command.busy}
            disabled={decision.exact !== undefined && typed !== decision.exact}
            onClick={() => {
              void command.run(async () => {
                await decision.action();
                onClose();
              }, decision.successMessage ?? "changeSaved");
            }}
          >
            {t(decision.label)}
          </Button>
        </>
      }
    >
      {decision.exact !== undefined && (
        <div className="mb-3">
          <Field
            label={
              <span>
                {before}
                <code className="font-mono">{decision.exact}</code>
                {after}
              </span>
            }
          >
            {(field) => (
              <Input
                {...field}
                value={typed}
                autoComplete="off"
                disabled={command.busy}
                onChange={(event) => {
                  setTyped(event.target.value);
                }}
              />
            )}
          </Field>
        </div>
      )}
      <CommandError error={command.error} />
    </ModalDialog>
  );
}
