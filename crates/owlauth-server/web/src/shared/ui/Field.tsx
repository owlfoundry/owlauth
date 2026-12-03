import { useSharedT } from "../i18n";
import { useId } from "react";
import type { ComponentPropsWithRef, ReactNode } from "react";

interface FieldControlProps {
  readonly id: string;
  readonly "aria-describedby"?: string;
  readonly "aria-invalid"?: true;
}

interface FieldProps {
  readonly id?: string;
  readonly label: ReactNode;
  readonly optional?: boolean;
  readonly description?: ReactNode;
  readonly error?: string;
  readonly children: (props: FieldControlProps) => ReactNode;
}

export function Field({ id, label, optional = false, description, error, children }: FieldProps) {
  const t = useSharedT();
  const generatedId = useId();
  const controlId = id ?? generatedId;
  const descriptionId = description == null ? undefined : `${controlId}-description`;
  const errorId = error ? `${controlId}-error` : undefined;
  const describedBy = [descriptionId, errorId].filter(Boolean).join(" ");

  return (
    <div className="grid min-w-0 gap-1.5">
      <label htmlFor={controlId} className="text-sm font-semibold text-owl-ink">
        {label}
        {optional && <span className="ml-2 font-normal text-owl-muted">{t("optional")}</span>}
      </label>
      {children({
        id: controlId,
        ...(describedBy ? { "aria-describedby": describedBy } : {}),
        ...(errorId ? { "aria-invalid": true } : {}),
      })}
      {descriptionId !== undefined && (
        <div id={descriptionId} className="text-xs text-owl-muted">
          {description}
        </div>
      )}
      {errorId !== undefined && (
        <p id={errorId} className="text-sm text-owl-danger" role="alert">
          {error}
        </p>
      )}
    </div>
  );
}

type NativeControl<Tag extends "input" | "select" | "textarea" | "button"> = Omit<
  ComponentPropsWithRef<Tag>,
  "style" | "dangerouslySetInnerHTML"
>;

const controlClass =
  "min-h-10 w-full rounded-md border border-owl-border-strong/80 bg-owl-surface px-3 py-2 text-sm text-owl-ink shadow-[0_1px_2px_rgb(19_32_28/0.04)] transition-colors placeholder:text-owl-subtle hover:border-owl-border-strong focus:border-owl-accent focus:outline-none focus:ring-2 focus:ring-owl-accent/20 disabled:cursor-not-allowed disabled:opacity-60 aria-invalid:border-owl-danger";

export function Input({ className, ...props }: NativeControl<"input">) {
  return <input {...props} className={`${controlClass} ${className ?? ""}`} />;
}

export function PasswordInput(props: Omit<NativeControl<"input">, "type">) {
  return <Input {...props} type="password" />;
}

export function Select({ className, ...props }: NativeControl<"select">) {
  return <select {...props} className={`${controlClass} ${className ?? ""}`} />;
}

export function Textarea({ className, ...props }: NativeControl<"textarea">) {
  const resizeClass = className?.includes("resize-") ? "" : "resize-y";
  return (
    <textarea rows={4} {...props} className={`${controlClass} ${resizeClass} ${className ?? ""}`} />
  );
}

export function Checkbox({ className, ...props }: Omit<NativeControl<"input">, "type">) {
  return (
    <input
      {...props}
      type="checkbox"
      className={`size-4 shrink-0 rounded-[3px] align-middle accent-owl-accent disabled:cursor-not-allowed ${className ?? ""}`}
    />
  );
}

type SwitchProps = Omit<NativeControl<"button">, "role" | "type" | "onClick" | "aria-checked"> & {
  readonly checked: boolean;
  readonly onCheckedChange: (checked: boolean) => void;
};

export function Switch({ checked, onCheckedChange, children, className, ...props }: SwitchProps) {
  return (
    <button
      {...props}
      type="button"
      role="switch"
      aria-checked={checked}
      onClick={() => {
        onCheckedChange(!checked);
      }}
      className={`group inline-flex min-h-8 items-center gap-2.5 rounded text-sm font-medium text-owl-ink disabled:cursor-not-allowed disabled:opacity-60 ${className ?? ""}`}
    >
      <span
        aria-hidden="true"
        className="flex h-6 w-11 shrink-0 items-center rounded-full border border-owl-border-strong bg-owl-sidebar p-0.5 group-aria-checked:border-owl-accent group-aria-checked:bg-owl-accent"
      >
        <span className="owl-switch-thumb size-4 rounded-full bg-owl-muted group-aria-checked:translate-x-5 group-aria-checked:bg-white" />
      </span>
      {children}
    </button>
  );
}

interface FormError {
  readonly message: string;
  readonly fieldId?: string;
}

export function FormErrorSummary({
  errors,
  title,
}: {
  readonly errors: readonly FormError[];
  readonly title?: string;
}) {
  const t = useSharedT();
  if (errors.length === 0) return null;
  return (
    <div
      role="alert"
      className="rounded-md border border-owl-danger-border bg-owl-danger-soft p-3 text-sm text-owl-danger"
    >
      <p className="font-semibold">{title ?? t("formErrors")}</p>
      <ul className="mt-1 list-disc space-y-1 pl-5">
        {errors.map(({ message, fieldId }) => (
          <li key={`${fieldId ?? "form"}:${message}`}>
            {fieldId === undefined ? (
              message
            ) : (
              <a className="underline" href={`#${fieldId}`}>
                {message}
              </a>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}
