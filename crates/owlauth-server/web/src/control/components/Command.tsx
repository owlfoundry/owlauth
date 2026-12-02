import { useRef, useState } from "react";

import { Button, InlineAlert, ModalDialog } from "../../shared/ui";
import { describeError } from "../api/client";
import type { OneTimeAttempt } from "../api/client";
import { useToast } from "../app/ToastProvider";

/** Mutations deliberately bypass the query cache. Callers decide what safe data to refresh. */
export function useCommand() {
  const pending = useRef(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const toast = useToast();
  async function run(action: () => Promise<void>, success?: string) {
    if (pending.current) return;
    pending.current = true;
    setBusy(true);
    setError(null);
    try {
      await action();
      if (success !== undefined) toast(success);
    } catch (cause) {
      setError(describeError(cause));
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

export function CommandError({ error }: { readonly error: string | null }) {
  return error === null ? null : <InlineAlert tone="danger">{error}</InlineAlert>;
}

export function OneTimeCommandError({
  error,
  attempt,
  onReset,
}: {
  readonly error: string | null;
  readonly attempt: OneTimeAttempt;
  readonly onReset: () => void;
}) {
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
          I checked the resource list; start a new attempt
        </Button>
      )}
    </>
  );
}

export interface Decision {
  readonly title: string;
  readonly description?: string;
  readonly label: string;
  readonly destructive?: boolean;
  readonly exact?: string;
  readonly action: () => Promise<void>;
}

export function DecisionDialog({
  decision,
  onClose,
}: {
  readonly decision: Decision;
  readonly onClose: () => void;
}) {
  const command = useCommand();
  const [typed, setTyped] = useState("");
  return (
    <ModalDialog
      open
      title={decision.title}
      description={decision.description}
      dismissible={!command.busy}
      onClose={onClose}
      actions={
        <>
          <Button disabled={command.busy} onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant={decision.destructive ? "danger" : "primary"}
            busy={command.busy}
            disabled={decision.exact !== undefined && typed !== decision.exact}
            onClick={() => {
              void command.run(async () => {
                await decision.action();
                onClose();
              });
            }}
          >
            {decision.label}
          </Button>
        </>
      }
    >
      {decision.exact !== undefined && (
        <label className="mb-3 grid gap-2 text-sm">
          Type <code className="font-mono">{decision.exact}</code> exactly to continue.
          <input
            className="rounded border border-owl-border-strong px-3 py-2"
            value={typed}
            autoComplete="off"
            disabled={command.busy}
            onChange={(event) => {
              setTyped(event.target.value);
            }}
          />
        </label>
      )}
      <CommandError error={command.error} />
    </ModalDialog>
  );
}
