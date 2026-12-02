import { LoaderCircle } from "lucide-react";
import { useId } from "react";
import type { ComponentProps, KeyboardEvent, ReactNode } from "react";
import { Link } from "react-router";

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
            className="break-words text-2xl font-semibold tracking-tight sm:text-3xl"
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
  bordered = false,
  children,
}: HeadingProps & {
  readonly bordered?: boolean;
  readonly children?: ReactNode;
}) {
  const titleId = useId();
  return (
    <section
      aria-labelledby={titleId}
      className={bordered ? "rounded-md border border-owl-border bg-owl-surface" : undefined}
    >
      <header
        className={`flex flex-wrap items-start justify-between gap-3 border-b border-owl-border pb-3 ${bordered ? "px-4 pt-4" : ""}`}
      >
        <div>
          <h2 id={titleId} className="text-base font-semibold">
            {title}
          </h2>
          {description != null && (
            <div className="mt-1 max-w-prose text-sm text-owl-muted">{description}</div>
          )}
        </div>
        {actions != null && <div className="flex flex-wrap gap-2">{actions}</div>}
      </header>
      <div className={bordered ? "p-4" : "pt-4"}>{children}</div>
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
    <dl className="border-t border-owl-border">
      {rows.map(({ id, term, value }) => (
        <div
          key={id}
          className="grid gap-1 border-b border-owl-border py-2.5 sm:grid-cols-[minmax(8rem,1fr)_minmax(0,2fr)] sm:gap-4"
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
}

export function DataTable<Row>({
  label,
  rows,
  columns,
  rowKey,
}: {
  readonly label: string;
  readonly rows: readonly Row[];
  readonly columns: readonly DataColumn<Row>[];
  readonly rowKey: (row: Row) => string;
}) {
  const id = useId();
  return (
    <div
      role="region"
      aria-labelledby={id}
      tabIndex={0}
      className="max-h-[60dvh] overflow-auto rounded-md border border-owl-border"
    >
      <table className="w-full border-separate border-spacing-0 text-left text-sm">
        <caption id={id} className="sr-only">
          {label}
        </caption>
        <thead>
          <tr>
            {columns.map(({ id: columnId, header }) => (
              <th
                key={columnId}
                scope="col"
                className="sticky top-0 z-10 border-b border-owl-border bg-owl-sidebar px-3 py-2 text-xs font-semibold text-owl-muted"
              >
                {header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="bg-owl-surface font-mono text-xs tabular-nums">
          {rows.map((row) => (
            <tr key={rowKey(row)} className="hover:bg-owl-surface-hover">
              {columns.map(({ id: columnId, cell, rowHeader = false }) => {
                const Tag = rowHeader ? "th" : "td";
                return (
                  <Tag
                    key={columnId}
                    scope={rowHeader ? "row" : undefined}
                    className="border-b border-owl-border px-3 py-2.5 text-left font-normal"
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

interface Tab {
  readonly id: string;
  readonly label: string;
}
interface LinkTab extends Tab {
  readonly to: ComponentProps<typeof Link>["to"];
}
interface ButtonTab extends Tab {
  readonly content: ReactNode;
  readonly disabled?: boolean;
}

type TabsProps = { readonly label: string; readonly activeId: string } & (
  | { readonly mode: "link"; readonly tabs: readonly LinkTab[] }
  | {
      readonly mode: "button";
      readonly tabs: readonly ButtonTab[];
      readonly onChange: (id: string) => void;
    }
);

function tabClass(active: boolean): string {
  return `inline-flex min-h-10 shrink-0 items-center border-b-2 px-3 text-sm font-semibold focus-visible:-outline-offset-2 ${active ? "border-owl-accent text-owl-accent forced-colors:border-[Highlight]" : "border-transparent text-owl-muted hover:text-owl-ink"}`;
}

export function Tabs(props: TabsProps) {
  const id = useId();
  const barClass = "flex overflow-x-auto border-b border-owl-border";
  if (props.mode === "link") {
    return (
      <nav aria-label={props.label} className={barClass}>
        {props.tabs.map((tab) => (
          <Link
            key={tab.id}
            to={tab.to}
            aria-current={tab.id === props.activeId ? "page" : undefined}
            className={tabClass(tab.id === props.activeId)}
          >
            {tab.label}
          </Link>
        ))}
      </nav>
    );
  }

  const enabled = props.tabs.filter((tab) => !tab.disabled);
  const active = enabled.find((tab) => tab.id === props.activeId) ?? enabled[0];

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
      <div role="tablist" aria-label={props.label} className={barClass}>
        {props.tabs.map((tab) => (
          <button
            key={tab.id}
            id={`${id}-tab-${tab.id}`}
            type="button"
            role="tab"
            aria-selected={tab === active}
            aria-controls={`${id}-panel-${tab.id}`}
            tabIndex={tab === active ? 0 : -1}
            disabled={tab.disabled}
            className={`${tabClass(tab === active)} disabled:opacity-60`}
            onClick={() => {
              props.onChange(tab.id);
            }}
            onKeyDown={(event) => {
              moveFocus(event, tab);
            }}
          >
            {tab.label}
          </button>
        ))}
      </div>
      {props.tabs.map((tab) => (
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
    <dl className="rounded-md border border-owl-border bg-owl-surface p-4">
      <dt className="owl-marker-label">{label}</dt>
      <dd className="mt-2 font-mono text-xl font-semibold tabular-nums">{value}</dd>
      {detail != null && <dd className="mt-1 text-xs text-owl-muted">{detail}</dd>}
    </dl>
  );
}

export function LoadingState({ label = "Loading…" }: { readonly label?: string }) {
  return (
    <div role="status" className="flex items-center gap-2 py-3 text-sm text-owl-muted">
      <LoaderCircle size={16} aria-hidden="true" className="owl-spinner motion-safe:animate-spin" />
      {label}
    </div>
  );
}

export function EmptyState({ title, description, actions }: HeadingProps) {
  return (
    <div className="rounded-md border border-dashed border-owl-border-strong bg-owl-surface-subtle p-4">
      <p className="text-sm font-semibold">{title}</p>
      {description != null && <div className="mt-1 text-sm text-owl-muted">{description}</div>}
      {actions != null && <div className="mt-3 flex flex-wrap gap-2">{actions}</div>}
    </div>
  );
}
