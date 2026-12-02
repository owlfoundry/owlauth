import { Check, Copy } from "lucide-react";
import { useState } from "react";

import { Button } from "./Button";

interface CopyButtonProps {
  readonly value: string;
  readonly label?: string;
}

function ClipboardControl({
  value,
  label = "Copy value",
  onFailure,
}: CopyButtonProps & { readonly onFailure?: () => void }) {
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
        aria-label={label}
        busy={state === "copying"}
        onClick={() => {
          void copy();
        }}
      >
        <Icon size={16} aria-hidden="true" />
      </Button>
      <span className="sr-only" role="status">
        {state === "copied" ? "Copied to clipboard." : ""}
      </span>
      {state === "failed" && (
        <span className="text-xs text-owl-danger" role="alert">
          {onFailure === undefined
            ? "Copy failed."
            : "Copy failed. Select and copy the value manually."}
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
    <span className="inline-flex min-w-0 flex-wrap items-center gap-1">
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
