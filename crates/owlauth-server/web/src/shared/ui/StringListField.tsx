import { en } from "../i18n/en";
import { useSharedT } from "../i18n";
import { Plus, X } from "lucide-react";
import { useId, useRef } from "react";
import type { ClipboardEvent, ReactNode } from "react";

import { Button } from "./Button";
import { Field, Input } from "./Field";

export function compactStringList(values: readonly string[]): string[] {
  return values.map((value) => value.trim()).filter((value) => value.length > 0);
}

type ItemValidator = (value: string, index: number) => string | undefined;

export function validateStringList(
  values: readonly string[],
  validateItem?: ItemValidator,
  duplicateMessage: string = en.duplicateValue,
): (string | undefined)[] {
  const seen = new Set<string>();
  return values.map((raw, index) => {
    const value = raw.trim();
    if (value === "") return undefined;
    if (seen.has(value)) return duplicateMessage;
    seen.add(value);
    return validateItem?.(value, index);
  });
}

interface StringListFieldProps {
  readonly label: string;
  readonly description?: ReactNode;
  readonly value: readonly string[];
  readonly onChange: (values: string[]) => void;
  readonly validateItem?: ItemValidator;
  readonly itemLabel?: string;
  readonly placeholder?: string;
  readonly placeholders?: readonly string[];
  readonly addLabel?: string;
  readonly disabled?: boolean;
}

export function StringListField({
  label,
  description,
  value,
  onChange,
  validateItem,
  itemLabel,
  addLabel,
  placeholders,
  placeholder,
  disabled = false,
}: StringListFieldProps) {
  const t = useSharedT();
  const id = useId();
  const addButton = useRef<HTMLButtonElement>(null);
  const rows = value.length === 0 ? [""] : value;
  const errors = validateStringList(rows, validateItem, t("duplicateValue"));
  const descriptionId = description == null ? undefined : `${id}-description`;

  function paste(index: number, event: ClipboardEvent<HTMLInputElement>) {
    const text = event.clipboardData.getData("text/plain");
    if (!/[\r\n]/u.test(text)) return;
    const values = compactStringList(text.split(/\r\n?|\n/u));
    if (values.length === 0) return;
    event.preventDefault();
    const { value: current, selectionStart, selectionEnd } = event.currentTarget;
    const first = values[0] ?? "";
    values[0] = `${current.slice(0, selectionStart ?? 0)}${first}`;
    const lastIndex = values.length - 1;
    values[lastIndex] =
      `${values[lastIndex] ?? ""}${current.slice(selectionEnd ?? current.length)}`;
    onChange([...rows.slice(0, index), ...values, ...rows.slice(index + 1)]);
  }

  return (
    <fieldset aria-describedby={descriptionId} disabled={disabled} className="min-w-0">
      <legend className="mb-1.5 text-sm font-semibold">{label}</legend>
      {descriptionId !== undefined && (
        <div id={descriptionId} className="mb-2 text-xs text-owl-muted">
          {description}
        </div>
      )}
      <div className="grid gap-2">
        {rows.map((row, index) => {
          const rowId = `${id}-${String(index)}`;
          const label = t("listItem", { item: itemLabel ?? t("value"), number: index + 1 });
          const error = errors[index];
          return (
            <div key={rowId} className="grid grid-cols-[minmax(0,1fr)_auto] items-start gap-2">
              <Field
                id={rowId}
                label={<span className="sr-only">{label}</span>}
                {...(error === undefined ? {} : { error })}
              >
                {(field) => (
                  <Input
                    {...field}
                    value={row}
                    placeholder={placeholders?.[index % placeholders.length] ?? placeholder}
                    onChange={(event) => {
                      onChange(
                        rows.map((current, position) =>
                          position === index ? event.target.value : current,
                        ),
                      );
                    }}
                    onPaste={(event) => {
                      paste(index, event);
                    }}
                  />
                )}
              </Field>
              <Button
                iconOnly
                variant="quiet"
                aria-label={t("remove", { label: label })}
                disabled={rows.length === 1 && row === ""}
                onClick={() => {
                  onChange(rows.filter((_, position) => position !== index));
                  addButton.current?.focus();
                }}
              >
                <X size={16} aria-hidden="true" />
              </Button>
            </div>
          );
        })}
      </div>
      <Button
        ref={addButton}
        variant="quiet"
        size="sm"
        className="mt-2"
        onClick={() => {
          onChange([...rows, ""]);
        }}
      >
        <Plus size={16} aria-hidden="true" />
        {addLabel ?? t("addValue")}
      </Button>
    </fieldset>
  );
}
