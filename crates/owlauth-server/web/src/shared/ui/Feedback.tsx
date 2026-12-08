import { useSharedT } from "../i18n";
import { X } from "lucide-react";
import { useEffect, useState } from "react";
import type { ReactNode } from "react";

import { Button } from "./Button";

export type FeedbackTone = "info" | "success" | "warning" | "danger";
const tones: Record<FeedbackTone, string> = {
  info: "border-owl-info-border bg-owl-info-soft text-owl-info",
  success: "border-owl-success-border bg-owl-success-soft text-owl-success",
  warning: "border-owl-warning-border bg-owl-warning-soft text-owl-warning",
  danger: "border-owl-danger-border bg-owl-danger-soft text-owl-danger",
};

export function StatusBadge({
  label,
  tone,
}: {
  readonly label: string;
  readonly tone?: FeedbackTone;
}) {
  return (
    <span
      className={`inline-flex items-center gap-2 rounded-sm border px-2 py-0.5 font-mono text-xs ${tone === undefined ? "border-owl-border bg-owl-sidebar text-owl-muted" : tones[tone]}`}
    >
      <span
        aria-hidden="true"
        className={`owl-status-dot size-2 shrink-0 bg-current ${tone === "success" ? "rounded-full" : tone === "warning" ? "rotate-45" : ""}`}
      />
      {label}
    </span>
  );
}

export function InlineAlert({
  tone = "info",
  title,
  actions,
  children,
}: {
  readonly tone?: FeedbackTone;
  readonly title?: string;
  readonly actions?: ReactNode;
  readonly children?: ReactNode;
}) {
  return (
    <div className={`rounded-md border px-4 py-3 text-sm ${tones[tone]}`}>
      <div role={tone === "danger" || tone === "warning" ? "alert" : "status"}>
        {title !== undefined && <p className="font-semibold">{title}</p>}
        {children}
      </div>
      {actions != null && <div className="mt-2 flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export interface Toast {
  readonly id: string;
  readonly title: string;
  readonly message?: string;
  readonly tone?: FeedbackTone;
  /** Use null for persistent notifications. Errors also require an in-context surface. */
  readonly durationMs?: number | null;
}

interface ToastItemProps {
  readonly toast: Toast;
  readonly onDismiss: (id: string) => void;
}

export function ToastItem({ toast, onDismiss }: ToastItemProps) {
  const t = useSharedT();
  const { id, durationMs = 6_000, tone = "info", title, message } = toast;
  const [hovered, setHovered] = useState(false);
  const [focused, setFocused] = useState(false);
  useEffect(() => {
    if (durationMs === null || hovered || focused) return;
    const timer = window.setTimeout(() => {
      onDismiss(id);
    }, durationMs);
    return () => {
      window.clearTimeout(timer);
    };
  }, [durationMs, id, onDismiss, hovered, focused]);

  return (
    // The list item observes interaction solely to pause dismissal; its button handles actions.
    // eslint-disable-next-line jsx-a11y/no-noninteractive-element-interactions
    <li
      onPointerEnter={() => {
        setHovered(true);
      }}
      onPointerLeave={() => {
        setHovered(false);
      }}
      onFocus={() => {
        setFocused(true);
      }}
      onBlur={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget)) setFocused(false);
      }}
      className={`pointer-events-auto flex items-start justify-between gap-3 rounded-md border px-4 py-3 shadow-sm ${tones[tone]}`}
    >
      <div role="status" aria-atomic="true">
        <p className="text-sm font-semibold">{title}</p>
        {message !== undefined && <p className="mt-1 text-sm">{message}</p>}
      </div>
      <Button
        variant="quiet"
        size="sm"
        iconOnly
        className="text-[inherit]! hover:bg-current/10!"
        aria-label={t("dismiss", { title: title })}
        onClick={() => {
          onDismiss(id);
        }}
      >
        <X size={16} aria-hidden="true" />
      </Button>
    </li>
  );
}

export function ToastViewport({
  toasts,
  onDismiss,
}: {
  readonly toasts: readonly Toast[];
  readonly onDismiss: (id: string) => void;
}) {
  const t = useSharedT();
  return (
    <ol
      aria-label={t("notifications")}
      className="pointer-events-none fixed inset-x-4 bottom-4 z-50 grid max-h-[calc(100dvh-2rem)] gap-2 overflow-y-auto sm:start-auto sm:w-96"
    >
      {toasts.slice(0, 4).map((toast) => (
        <ToastItem key={toast.id} toast={toast} onDismiss={onDismiss} />
      ))}
    </ol>
  );
}
