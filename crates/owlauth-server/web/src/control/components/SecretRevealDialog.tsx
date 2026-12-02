import { useCallback, useId, useLayoutEffect, useRef, useState } from "react";

import { Button, Checkbox, Field, InlineAlert, ModalDialog, Textarea } from "../../shared/ui";

interface Reveal {
  readonly title: string;
  readonly label: string;
  readonly description: string;
  readonly acknowledgement: string;
}

export function useSecretReveal() {
  const value = useRef("");
  const mounted = useRef(false);
  const [reveal, setReveal] = useState<Reveal | null>(null);
  useLayoutEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      value.current = "";
    };
  }, []);
  const close = useCallback(() => {
    value.current = "";
    setReveal(null);
  }, []);
  return {
    show(details: Reveal, secret: string) {
      if (!mounted.current) return;
      value.current = secret;
      setReveal(details);
    },
    dialog:
      reveal === null ? null : (
        <SecretRevealDialog details={reveal} value={value} onClose={close} />
      ),
  };
}

export function SecretRevealDialog({
  details,
  value,
  onClose,
}: {
  readonly details: Reveal;
  readonly value: { current: string };
  readonly onClose: () => void;
}) {
  const acknowledgementId = useId();
  const [stored, setStored] = useState(false);
  const [copied, setCopied] = useState(false);
  const [failed, setFailed] = useState(false);
  // Callback ref manages the DOM copy without putting secret material in React props/state.
  const populate = useCallback(
    (element: HTMLTextAreaElement | null) => {
      if (element === null) return;
      element.value = value.current;
      return () => {
        element.value = "";
      };
    },
    [value],
  );

  return (
    <ModalDialog
      open
      dismissible={false}
      title={details.title}
      description={details.description}
      onClose={onClose}
      actions={
        <Button variant="primary" disabled={!stored} onClick={onClose}>
          Done
        </Button>
      }
    >
      <div className="grid gap-3">
        <Field label={details.label}>
          {(props) => (
            <Textarea
              {...props}
              readOnly
              ref={populate}
              rows={3}
              className="resize-none bg-owl-surface-subtle font-mono text-xs"
            />
          )}
        </Field>
        <div className="flex items-center gap-2">
          <Button
            size="sm"
            onClick={() => {
              setFailed(false);
              void (async () => {
                try {
                  await navigator.clipboard.writeText(value.current);
                  setCopied(true);
                } catch {
                  setFailed(true);
                }
              })();
            }}
          >
            Copy {details.label.toLowerCase()}
          </Button>
          <span role="status" className="text-xs text-owl-muted">
            {copied ? "Copied to clipboard." : ""}
          </span>
        </div>
        {failed && (
          <InlineAlert tone="warning">Copy failed. Select and copy the value manually.</InlineAlert>
        )}
        <label htmlFor={acknowledgementId} className="flex items-center gap-2 text-sm">
          <Checkbox
            id={acknowledgementId}
            checked={stored}
            onChange={(event) => {
              setStored(event.target.checked);
            }}
          />
          {details.acknowledgement}
        </label>
      </div>
    </ModalDialog>
  );
}
