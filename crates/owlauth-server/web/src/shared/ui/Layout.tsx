import { useSharedT } from "../i18n";
import { Inbox, LoaderCircle } from "lucide-react";
import { useId } from "react";
import type { KeyboardEvent, ReactNode } from "react";

interface HeadingProps {
  readonly title: string;
  readonly description?: ReactNode;
  readonly actions?: ReactNode;
}

export function PageHeader({
  eyebrow,
  title,
  description,
  status,
  actions,
}: HeadingProps & {
  readonly eyebrow?: string;
  readonly status?: ReactNode;
}) {
  return (
    <header className="flex flex-wrap items-start justify-between gap-4 border-b border-owl-border pb-5">
      <div className="min-w-0">
        {eyebrow !== undefined && <p className="owl-marker-label mb-2">{eyebrow}</p>}
        <div className="flex flex-wrap items-center gap-3">
          <h1
            tabIndex={-1}
            className="break-words text-2xl font-semibold tracking-tight focus:outline-none sm:text-3xl"
          >
            {title}
          </h1>
          {status}
        </div>
        {description != null && (
          <div className="mt-2 max-w-prose text-sm text-owl-muted">{description}</div>
        )}
      </div>
      {actions != null && <div className="flex flex-wrap gap-2">{actions}</div>}
    </header>
  );
}

export function Section({
  title,
  description,
  actions,
  bordered = true,
  tone = "default",
  children,
}: HeadingProps & {
  readonly bordered?: boolean;
  readonly tone?: "default" | "danger";
  readonly children?: ReactNode;
}) {
  const titleId = useId();
  const danger = tone === "danger";
  const containerClass = bordered
    ? danger
      ? "rounded-lg border border-owl-danger-border bg-owl-surface shadow-[0_1px_2px_rgb(19_32_28/0.04)]"
      : "rounded-lg border border-owl-border bg-owl-surface shadow-[0_1px_2px_rgb(19_32_28/0.04)]"
    : undefined;
  const headerClass = bordered
    ? `flex flex-wrap items-start justify-between gap-3 rounded-t-lg border-b ${danger ? "border-owl-danger-border bg-owl-danger-soft/60" : "border-owl-border bg-owl-surface-subtle/60"} px-5 py-3.5`
    : `flex flex-wrap items-start justify-between gap-3 border-b ${danger ? "border-owl-danger-border" : "border-owl-border"} pb-3`;
  return (
    <section aria-labelledby={titleId} className={containerClass}>
      <header className={headerClass}>
        <div className="min-w-0">
          <h2 id={titleId} className={`text-base font-semibold ${danger ? "text-owl-danger" : ""}`}>
            {title}
          </h2>
          {description != null && (
            <div className="mt-1 max-w-3xl text-sm text-owl-muted">{description}</div>
          )}
        </div>
        {actions != null && <div className="flex flex-wrap gap-2">{actions}</div>}
      </header>
      <div className={bordered ? "rounded-b-lg p-5" : "pt-4"}>{children}</div>
    </section>
  );
}

export interface SpecRow {
  readonly id: string;
  readonly term: string;
  readonly value: ReactNode;
}

export function SpecList({ rows }: { readonly rows: readonly SpecRow[] }) {
  return (
    <dl className="-my-2 divide-y divide-owl-border">
      {rows.map(({ id, term, value }) => (
        <div
          key={id}
          className="grid items-baseline gap-1 py-2.5 sm:grid-cols-[12.5rem_minmax(0,1fr)] sm:gap-4"
        >
          <dt className="font-mono text-xs text-owl-muted">{term}</dt>
          <dd className="min-w-0 break-words text-sm text-owl-ink">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

export interface DataColumn<Row> {
  readonly id: string;
  readonly header: ReactNode;
  readonly cell: (row: Row) => ReactNode;
  readonly rowHeader?: boolean;
  readonly wrap?: boolean;
}

export function DataTable<Row>({
  label,
  rows,
  columns,
  rowKey,
  selectedKey,
}: {
  readonly label: string;
  readonly rows: readonly Row[];
  readonly columns: readonly DataColumn<Row>[];
  readonly rowKey: (row: Row) => string;
  readonly selectedKey?: string | null;
}) {
  const id = useId();
  return (
    <div
      role="region"
      aria-labelledby={id}
      tabIndex={0}
      className="max-h-[60dvh] overflow-auto rounded-lg border border-owl-border bg-owl-surface shadow-[0_1px_2px_rgb(19_32_28/0.04)]"
    >
      <table className="w-full border-separate border-spacing-0 text-start text-sm [&_tbody_tr:last-child_th]:border-b-0 [&_tbody_tr:last-child_td]:border-b-0">
        <caption id={id} className="sr-only">
          {label}
        </caption>
        <thead>
          <tr>
            {columns.map(({ id: columnId, header }) => (
              <th
                key={columnId}
                scope="col"
                className="sticky top-0 z-10 whitespace-nowrap border-b border-owl-border bg-owl-sidebar px-3.5 py-2.5 text-start font-mono text-[11px] font-semibold uppercase tracking-wider text-owl-muted"
              >
                {header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="bg-owl-surface font-sans text-sm text-owl-ink tabular-nums">
          {rows.map((row) => (
            <tr
              key={rowKey(row)}
              className={
                rowKey(row) === selectedKey
                  ? "bg-owl-accent-soft transition-colors"
                  : "transition-colors hover:bg-owl-surface-hover"
              }
            >
              {columns.map(({ id: columnId, cell, rowHeader = false, wrap = false }) => {
                const Tag = rowHeader ? "th" : "td";
                return (
                  <Tag
                    key={columnId}
                    scope={rowHeader ? "row" : undefined}
                    className={`border-b border-owl-border px-3.5 py-2.5 text-start font-normal ${wrap ? "" : "whitespace-nowrap"}`}
                  >
                    {cell(row)}
                  </Tag>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

interface ButtonTab {
  readonly id: string;
  readonly label: string;
  readonly content: ReactNode;
  readonly disabled?: boolean;
}

export const tabBarClassName = "flex gap-6 overflow-x-auto border-b border-owl-border";

export function tabItemClassName(active: boolean): string {
  return `inline-flex min-h-10 shrink-0 cursor-pointer items-center border-b-2 px-0.5 text-sm font-semibold transition-colors focus-visible:-outline-offset-2 ${active ? "border-owl-accent text-owl-accent forced-colors:border-[Highlight]" : "border-transparent text-owl-muted hover:text-owl-ink"}`;
}

export function Tabs({
  label,
  activeId,
  tabs,
  onChange,
}: {
  readonly label: string;
  readonly activeId: string;
  readonly tabs: readonly ButtonTab[];
  readonly onChange: (id: string) => void;
}) {
  const id = useId();
  const enabled = tabs.filter((tab) => !tab.disabled);
  const active = enabled.find((tab) => tab.id === activeId) ?? enabled[0];

  function moveFocus(event: KeyboardEvent<HTMLButtonElement>, tab: ButtonTab) {
    const key = event.key;
    if (key !== "ArrowLeft" && key !== "ArrowRight" && key !== "Home" && key !== "End") return;
    event.preventDefault();
    const index = enabled.indexOf(tab);
    const next =
      key === "Home"
        ? enabled[0]
        : key === "End"
          ? enabled.at(-1)
          : enabled[(index + enabled.length + (key === "ArrowRight" ? 1 : -1)) % enabled.length];
    if (next !== undefined)
      event.currentTarget.ownerDocument.getElementById(`${id}-tab-${next.id}`)?.focus();
  }

  return (
    <>
      <div role="tablist" aria-label={label} className={tabBarClassName}>
        {tabs.map((tab) => (
          <button
            key={tab.id}
            id={`${id}-tab-${tab.id}`}
            type="button"
            role="tab"
            aria-selected={tab === active}
            aria-controls={`${id}-panel-${tab.id}`}
            tabIndex={tab === active ? 0 : -1}
            disabled={tab.disabled}
            className={`${tabItemClassName(tab === active)} disabled:opacity-60`}
            onClick={() => {
              onChange(tab.id);
            }}
            onKeyDown={(event) => {
              moveFocus(event, tab);
            }}
          >
            {tab.label}
          </button>
        ))}
      </div>
      {tabs.map((tab) => (
        <div
          key={tab.id}
          id={`${id}-panel-${tab.id}`}
          role="tabpanel"
          aria-labelledby={`${id}-tab-${tab.id}`}
          hidden={tab !== active}
          tabIndex={0}
          className="pt-4"
        >
          {tab === active ? tab.content : null}
        </div>
      ))}
    </>
  );
}

export function MetricCard({
  label,
  value,
  detail,
}: {
  readonly label: string;
  readonly value: ReactNode;
  readonly detail?: ReactNode;
}) {
  return (
    <dl className="rounded-lg border border-owl-border bg-owl-surface p-5 shadow-[0_1px_2px_rgb(19_32_28/0.04)] transition-colors hover:border-owl-border-strong">
      <dt className="owl-marker-label">{label}</dt>
      <dd className="mt-3 font-mono text-3xl font-semibold tracking-tight text-owl-ink tabular-nums">
        {value}
      </dd>
      {detail != null && <dd className="mt-3 text-xs text-owl-muted">{detail}</dd>}
    </dl>
  );
}

export function LoadingState({ label }: { readonly label?: string }) {
  const t = useSharedT();
  return (
    <div role="status" className="flex items-center gap-2 py-3 text-sm text-owl-muted">
      <LoaderCircle size={16} aria-hidden="true" className="owl-spinner motion-safe:animate-spin" />
      {label ?? t("loading")}
    </div>
  );
}

export function EmptyState({
  title,
  description,
  actions,
  icon,
}: HeadingProps & { readonly icon?: ReactNode }) {
  return (
    <div className="rounded-lg border border-dashed border-owl-border-strong bg-owl-surface-subtle p-5">
      <div
        className="mb-3 grid size-8 place-items-center rounded-md border border-owl-border bg-owl-surface text-owl-muted"
        aria-hidden="true"
      >
        {icon ?? <Inbox size={17} />}
      </div>
      <p className="text-sm font-semibold">{title}</p>
      {description != null && <div className="mt-1 text-sm text-owl-muted">{description}</div>}
      {actions != null && <div className="mt-3 flex flex-wrap gap-2">{actions}</div>}
    </div>
  );
}
