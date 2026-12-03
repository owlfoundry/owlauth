import { useSharedT } from "../i18n";
import { splitMessage } from "../i18n/messages";
import { X } from "lucide-react";
import { useId, useEffect, useRef, useState } from "react";
import type { MouseEvent, ReactNode } from "react";

import { Button } from "./Button";
import { Field, Input } from "./Field";
import { LanguageSwitcher } from "./LanguageSwitcher";

interface DialogProps {
  readonly open: boolean;
  readonly title: string;
  readonly description?: ReactNode;
  readonly onClose: () => void;
  readonly actions?: ReactNode;
  readonly children?: ReactNode;
}

interface ModalDialogProps extends DialogProps {
  readonly dismissible?: boolean;
  readonly size?: "sm" | "md" | "lg";
}

interface SideSheetProps extends DialogProps {
  readonly side: "left" | "right";
  readonly size?: "md" | "lg";
  readonly flush?: boolean;
}

function NativeDialog({
  open,
  title,
  description,
  dismissible = true,
  size = "md",
  side,
  flush = false,
  onClose,
  actions,
  children,
}: ModalDialogProps & { readonly side?: "left" | "right"; readonly flush?: boolean }) {
  const t = useSharedT();
  const id = useId();
  const dialogRef = useRef<HTMLDialogElement>(null);
  const backdropPress = useRef(false);
  const descriptionId = description == null ? undefined : `${id}-description`;

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!open || dialog === null) return;
    const previous = dialog.ownerDocument.activeElement;
    dialog.showModal();
    return () => {
      if (dialog.open) dialog.close();
      if (previous instanceof HTMLElement && previous.isConnected) previous.focus();
    };
  }, [open]);

  function isBackdrop(event: MouseEvent<HTMLDialogElement>): boolean {
    if (event.target !== event.currentTarget) return false;
    const { left, right, top, bottom } = event.currentTarget.getBoundingClientRect();
    return (
      event.clientX < left || event.clientX > right || event.clientY < top || event.clientY > bottom
    );
  }

  return (
    // The backdrop is pointer-only; native cancel provides the keyboard equivalent.
    // eslint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/no-noninteractive-element-interactions
    <dialog
      ref={dialogRef}
      className="owl-dialog"
      data-size={size}
      data-side={side}
      aria-labelledby={`${id}-title`}
      aria-describedby={descriptionId}
      onCancel={(event) => {
        event.preventDefault();
        if (dismissible) onClose();
      }}
      onMouseDown={(event) => {
        backdropPress.current = isBackdrop(event);
      }}
      onClick={(event) => {
        const pressedBackdrop = backdropPress.current;
        backdropPress.current = false;
        if (dismissible && pressedBackdrop && isBackdrop(event)) onClose();
      }}
    >
      <div className={flush ? "flex h-full min-h-0 flex-col" : "flex min-h-full flex-col"}>
        <header className="flex shrink-0 flex-wrap items-start justify-between gap-3 border-b border-owl-border px-5 py-4">
          <div className="min-w-0 flex-1 basis-36 wrap-anywhere">
            <h2 id={`${id}-title`} className="text-lg font-semibold text-owl-ink">
              {title}
            </h2>
            {descriptionId !== undefined && (
              <div id={descriptionId} className="mt-1 text-sm text-owl-muted">
                {description}
              </div>
            )}
          </div>
          <div className="ml-auto flex shrink-0 items-center gap-1">
            <LanguageSwitcher />
            {dismissible && (
              <Button
                iconOnly
                variant="quiet"
                size="sm"
                aria-label={t("closeDialog")}
                onClick={onClose}
              >
                <X size={16} aria-hidden="true" />
              </Button>
            )}
          </div>
        </header>
        {children != null && (
          <div className={flush ? "flex min-h-0 flex-1 flex-col overflow-hidden" : "grow p-5"}>
            {children}
          </div>
        )}
        {actions != null && (
          <footer className="mt-auto flex flex-wrap justify-end gap-2 border-t border-owl-border bg-owl-surface-subtle px-5 py-4">
            {actions}
          </footer>
        )}
      </div>
    </dialog>
  );
}

export function ModalDialog(props: ModalDialogProps) {
  return <NativeDialog {...props} />;
}

export function SideSheet(props: SideSheetProps) {
  return <NativeDialog {...props} />;
}

interface ConfirmDialogProps extends Omit<DialogProps, "actions" | "children"> {
  readonly confirmLabel: string;
  readonly destructive?: boolean;
  readonly requireText?: string;
  readonly busy?: boolean;
  readonly onConfirm: () => void;
}

function ConfirmContent({
  confirmLabel,
  destructive = false,
  requireText,
  busy = false,
  onConfirm,
  onClose,
  ...props
}: ConfirmDialogProps) {
  const t = useSharedT();
  const [typed, setTyped] = useState("");
  const guarded = requireText !== undefined;
  const [before, after] = splitMessage(t("exactConfirmation"), "value");
  return (
    <ModalDialog
      {...props}
      size="sm"
      dismissible={!busy}
      onClose={onClose}
      actions={
        <>
          <Button onClick={onClose} disabled={busy}>
            {t("cancel")}
          </Button>
          <Button
            variant={destructive ? "danger" : "primary"}
            busy={busy}
            disabled={guarded && typed !== requireText}
            onClick={onConfirm}
          >
            {confirmLabel}
          </Button>
        </>
      }
    >
      {guarded && (
        <Field
          label={t("confirmationText")}
          description={
            <>
              {before}
              <code className="font-mono">{requireText}</code>
              {after}
            </>
          }
        >
          {(field) => (
            <Input
              {...field}
              autoComplete="off"
              value={typed}
              disabled={busy}
              onChange={(event) => {
                setTyped(event.target.value);
              }}
            />
          )}
        </Field>
      )}
    </ModalDialog>
  );
}

export function ConfirmDialog(props: ConfirmDialogProps) {
  return props.open ? <ConfirmContent key={props.requireText} {...props} /> : null;
}
