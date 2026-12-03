import { useSharedT } from "../i18n";
import { Check, Copy } from "lucide-react";
import { useState } from "react";

import { Button } from "./Button";

interface CopyButtonProps {
  readonly value: string;
  readonly label?: string;
}

function ClipboardControl({
  value,
  label,
  onFailure,
}: CopyButtonProps & { readonly onFailure?: () => void }) {
  const t = useSharedT();
  const [state, setState] = useState<"idle" | "copying" | "copied" | "failed">("idle");

  async function copy() {
    setState("copying");
    try {
      await navigator.clipboard.writeText(value);
      setState("copied");
    } catch {
      setState("failed");
      onFailure?.();
    }
  }

  const Icon = state === "copied" ? Check : Copy;
  return (
    <span className="inline-flex flex-wrap items-center gap-2">
      <Button
        iconOnly
        variant="quiet"
        size="sm"
        aria-label={label ?? t("copyValue")}
        busy={state === "copying"}
        onClick={() => {
          void copy();
        }}
      >
        <Icon size={16} aria-hidden="true" />
      </Button>
      <span className="sr-only" role="status">
        {state === "copied" ? t("copied") : ""}
      </span>
      {state === "failed" && (
        <span className="text-xs text-owl-danger" role="alert">
          {onFailure === undefined ? t("copyFailed") : t("copyFailedManual")}
        </span>
      )}
    </span>
  );
}

export function CopyButton(props: CopyButtonProps) {
  return <ClipboardControl key={props.value} {...props} />;
}

interface CopyValueProps extends CopyButtonProps {
  readonly displayValue?: string;
}

function CopyableCode({ displayValue, value, label }: CopyValueProps) {
  const [showFullValue, setShowFullValue] = useState(false);
  return (
    <span className="inline-flex min-w-0 items-center gap-1">
      <code className="break-all font-mono text-xs">
        {showFullValue ? value : (displayValue ?? value)}
      </code>
      <ClipboardControl
        value={value}
        {...(label === undefined ? {} : { label })}
        onFailure={() => {
          setShowFullValue(true);
        }}
      />
    </span>
  );
}

export function CopyValue(props: CopyValueProps) {
  return <CopyableCode key={props.value} {...props} />;
}
