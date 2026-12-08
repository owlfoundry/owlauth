import { Check, ChevronsUpDown } from "lucide-react";
import { useEffect, useId, useRef, useState } from "react";
import type { ReactNode } from "react";

interface Choice {
  readonly value: string;
  readonly label: string;
  readonly lang?: string;
  readonly badge?: string | undefined;
  readonly detail?: string | undefined;
}

const popoverLimits = [
  [256, "max-h-64"],
  [224, "max-h-56"],
  [192, "max-h-48"],
  [160, "max-h-40"],
  [128, "max-h-32"],
  [104, "max-h-26"],
] as const;

function placement(trigger: HTMLButtonElement): string {
  const rect = trigger.getBoundingClientRect();
  const viewport = trigger.closest("[data-select-viewport], dialog")?.getBoundingClientRect();
  const below =
    Math.min(window.innerHeight, viewport?.bottom ?? window.innerHeight) - rect.bottom - 8;
  const above = rect.top - Math.max(0, viewport?.top ?? 0) - 8;
  const up = below < 256 && above > below;
  const limit = popoverLimits.find(([px]) => px <= (up ? above : below));
  if (limit === undefined) return "relative mt-1 max-h-40";
  return `absolute inset-x-0 ${up ? "bottom-full mb-1" : "top-full mt-1"} ${limit[1]}`;
}

export function Select({
  id,
  name,
  value,
  defaultValue = "",
  options,
  placeholder,
  onValueChange,
  className,
  disabled,
  required,
  icon,
  footer,
  "aria-label": label,
  "aria-invalid": invalid,
  "aria-describedby": description,
}: {
  readonly id?: string;
  readonly name?: string;
  readonly value?: string;
  readonly defaultValue?: string;
  readonly options: readonly Choice[];
  readonly placeholder?: string;
  readonly onValueChange?: (value: string) => void;
  readonly className?: string;
  readonly disabled?: boolean;
  readonly required?: boolean;
  readonly icon?: ReactNode;
  readonly footer?: ReactNode;
  readonly "aria-label"?: string;
  readonly "aria-invalid"?: true;
  readonly "aria-describedby"?: string;
}) {
  const listId = useId();
  const wrapper = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const menu = useRef<HTMLDivElement>(null);
  const [local, setLocal] = useState(defaultValue);
  const [open, setOpen] = useState(false);
  const [position, setPosition] = useState("");
  const [index, setIndex] = useState(0);
  const selected = options.findIndex((option) => option.value === (value ?? local));
  const active = options[index];
  const optionId = (position: number) => `${listId}-${String(position)}`;
  const current = options[selected];

  useEffect(() => {
    if (!open) return;
    function dismiss(event: Event) {
      if (event.target instanceof Node && !wrapper.current?.contains(event.target)) setOpen(false);
    }
    function escapeFooter(event: KeyboardEvent) {
      if (
        event.key === "Escape" &&
        event.target instanceof Node &&
        wrapper.current?.contains(event.target) &&
        event.target !== trigger.current
      ) {
        event.preventDefault();
        setOpen(false);
        trigger.current?.focus();
      }
    }
    document.addEventListener("pointerdown", dismiss);
    document.addEventListener("focusin", dismiss);
    document.addEventListener("keydown", escapeFooter);
    return () => {
      document.removeEventListener("pointerdown", dismiss);
      document.removeEventListener("focusin", dismiss);
      document.removeEventListener("keydown", escapeFooter);
    };
  }, [open]);

  useEffect(() => {
    if (!open || menu.current === null) return;
    const item = document.getElementById(`${listId}-${String(index)}`);
    if (item === null) return;
    const viewport = menu.current.getBoundingClientRect();
    const bounds = item.getBoundingClientRect();
    if (bounds.top < viewport.top) menu.current.scrollTop -= viewport.top - bounds.top;
    else if (bounds.bottom > viewport.bottom)
      menu.current.scrollTop += bounds.bottom - viewport.bottom;
  }, [index, listId, open]);

  function show(at: number) {
    if (trigger.current !== null) setPosition(placement(trigger.current));
    setIndex(at);
    setOpen(true);
  }

  function choose(option: Choice) {
    setLocal(option.value);
    setOpen(false);
    trigger.current?.focus();
    onValueChange?.(option.value);
  }

  return (
    <div ref={wrapper} className="relative min-w-0">
      {name !== undefined && (
        <input type="hidden" name={name} value={value ?? local} disabled={disabled} />
      )}
      <button
        ref={trigger}
        id={id}
        type="button"
        role="combobox"
        aria-label={label}
        aria-describedby={description}
        aria-invalid={invalid}
        aria-required={required}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={listId}
        aria-activedescendant={open && active !== undefined ? optionId(index) : undefined}
        disabled={disabled}
        className={`flex min-h-10 w-full cursor-pointer items-center gap-2 rounded-md border border-owl-border-strong/80 bg-owl-surface px-3 py-2 text-start text-sm text-owl-ink shadow-xs transition-colors hover:border-owl-border-strong focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-owl-accent disabled:cursor-not-allowed disabled:opacity-60 ${className ?? ""}`}
        onClick={() => {
          if (open) setOpen(false);
          else show(Math.max(selected, 0));
        }}
        onKeyDown={(event) => {
          switch (event.key) {
            case "Escape":
              if (open) {
                event.preventDefault();
                event.stopPropagation();
                setOpen(false);
              }
              return;
            case "ArrowDown":
            case "ArrowUp": {
              event.preventDefault();
              const last = Math.max(0, options.length - 1);
              if (!open) show(selected >= 0 ? selected : event.key === "ArrowDown" ? 0 : last);
              else
                setIndex((current) =>
                  Math.min(Math.max(0, current + (event.key === "ArrowDown" ? 1 : -1)), last),
                );
              return;
            }
            case "Home":
            case "End": {
              event.preventDefault();
              const at = event.key === "Home" ? 0 : Math.max(0, options.length - 1);
              if (open) setIndex(at);
              else show(at);
              return;
            }
            case "Enter":
            case " ":
              event.preventDefault();
              if (!open) show(Math.max(selected, 0));
              else if (active !== undefined) choose(active);
          }
        }}
      >
        {icon}
        <span className="min-w-0 flex-1">
          <span className="block truncate" lang={current?.lang}>
            {current?.label ?? placeholder}
          </span>
          {current?.detail && (
            <small className="block truncate text-owl-muted" title={current.detail}>
              {current.detail}
            </small>
          )}
        </span>
        {current?.badge && (
          <span className="shrink-0 rounded bg-owl-surface-hover px-1.5 text-[10px] text-owl-muted">
            {current.badge}
          </span>
        )}
        <ChevronsUpDown size={15} aria-hidden="true" className="shrink-0 text-owl-muted" />
      </button>
      <div
        hidden={!open}
        className={`z-40 min-w-full flex-col rounded-lg border border-owl-border bg-owl-surface p-1 shadow-[0_12px_32px_-8px_rgb(19_32_28/0.16),0_2px_6px_rgb(19_32_28/0.06)] ${open ? "flex" : "hidden"} ${position}`}
      >
        <div
          ref={menu}
          id={listId}
          role="listbox"
          aria-label={label}
          aria-labelledby={label === undefined ? id : undefined}
          className="min-h-0 max-h-44 overflow-y-auto"
        >
          {options.map((option, position) => (
            // The combobox keeps keyboard focus; this pointer handler is the same action as Enter.
            // eslint-disable-next-line jsx-a11y/click-events-have-key-events
            <div
              id={optionId(position)}
              key={option.value}
              role="option"
              lang={option.lang}
              tabIndex={-1}
              aria-selected={position === selected}
              aria-label={[option.label, option.detail, option.badge].filter(Boolean).join(" ")}
              onMouseDown={(event) => {
                event.preventDefault();
              }}
              onClick={() => {
                choose(option);
              }}
              className={`flex min-w-0 cursor-pointer items-center gap-2 rounded-md px-2 py-1.5 text-sm transition-colors hover:bg-owl-surface-hover ${position === index ? "bg-owl-accent-soft text-owl-accent" : "text-owl-ink"}`}
            >
              <span className="min-w-0 flex-1 wrap-anywhere">
                {option.label}
                {option.detail && <small className="block text-owl-muted">{option.detail}</small>}
              </span>
              {option.badge && (
                <span className="shrink-0 rounded bg-owl-surface-hover px-1.5 text-[10px] text-owl-muted">
                  {option.badge}
                </span>
              )}
              {position === selected && (
                <Check size={15} aria-hidden="true" className="shrink-0 text-owl-accent" />
              )}
            </div>
          ))}
        </div>
        {footer != null && (
          <div className="mt-1 shrink-0 border-t border-owl-border pt-1">{footer}</div>
        )}
      </div>
    </div>
  );
}
