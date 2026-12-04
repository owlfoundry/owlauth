import { useSharedT } from "../../shared/i18n";
import type { ControlMessageKey } from "../i18n";
import { useControlT } from "../i18n";
import { Check, Copy } from "lucide-react";
import { useEffect, useCallback, useId, useLayoutEffect, useRef, useState } from "react";

import {
  Button,
  Checkbox,
  Field,
  InlineAlert,
  ModalDialog,
  Textarea,
  Timestamp,
} from "../../shared/ui";

interface Reveal {
  readonly title: ControlMessageKey;
  readonly label: ControlMessageKey;
  readonly description: ControlMessageKey;
  readonly acknowledgement: ControlMessageKey;
  readonly expiresAt?: string | undefined;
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
  const t = useControlT();
  const shared = useSharedT();
  const acknowledgementId = useId();
  const [stored, setStored] = useState(false);
  const [copied, setCopied] = useState(false);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => {
      setCopied(false);
    }, 1800);
    return () => {
      window.clearTimeout(timer);
    };
  }, [copied]);
  const Icon = copied ? Check : Copy;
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
      title={t(details.title)}
      description={t(details.description)}
      onClose={onClose}
      actions={
        <Button variant="primary" disabled={!stored} onClick={onClose}>
          {t("done")}
        </Button>
      }
    >
      <div className="grid gap-3">
        <Field label={t(details.label)}>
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
            <Icon size={14} aria-hidden="true" />
            {t("copyLabel", { label: t(details.label) })}
          </Button>
          <span role="status" className="text-xs text-owl-muted">
            {copied ? shared("copied") : ""}
          </span>
        </div>
        {details.expiresAt !== undefined && (
          <p className="text-sm text-owl-muted">
            {t("expires")}: <Timestamp value={details.expiresAt} />
          </p>
        )}
        {failed && <InlineAlert tone="warning">{shared("copyFailedManual")}</InlineAlert>}
        <label htmlFor={acknowledgementId} className="flex items-center gap-2 text-sm">
          <Checkbox
            id={acknowledgementId}
            checked={stored}
            onChange={(event) => {
              setStored(event.target.checked);
            }}
          />
          {t(details.acknowledgement)}
        </label>
      </div>
    </ModalDialog>
  );
}
