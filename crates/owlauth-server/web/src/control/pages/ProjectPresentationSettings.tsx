import { useState } from "react";

import { hostedLoginCopy } from "../../shared/i18n/hosted-login-copy";
import { SUPPORTED_LOCALES, localeNames } from "../../shared/i18n/locale";
import { splitMessage } from "../../shared/i18n/messages";
import { Button, Field, InlineAlert, Section, Select, Switch } from "../../shared/ui";
import { read, write } from "../api/client";
import type { Schema } from "../api/client";
import { ControlRequestError } from "../api/errors";
import { projectParams, projectPath } from "../api/paths";
import { keys, useRead } from "../api/queries";
import { useUnlocked } from "../app/ControlSessionProvider";
import { useUnsavedChanges } from "../app/UnsavedChangesGuard";
import { CommandError, useCommand } from "../components/Command";
import { Resource } from "../components/Resources";
import { useControlT } from "../i18n";

const accents = {
  teal: "presentationTeal",
  neutral: "presentationNeutral",
  blue: "presentationBlue",
  indigo: "presentationIndigo",
  emerald: "presentationEmerald",
  amber: "presentationAmber",
  rose: "presentationRose",
} as const satisfies Record<Schema<"AccentTheme">, string>;
const schemes = {
  system: "presentationSystem",
  light: "presentationLight",
  dark: "presentationDark",
} as const;
const surfaces = { grid: "presentationGrid", plain: "presentationPlain" } as const;
const route = `${projectPath}/presentation` as const;
const locales = SUPPORTED_LOCALES.map((value) => ({
  value,
  label: localeNames[value],
  lang: value,
}));

export function ProjectPresentationSettings({ id }: { readonly id: string }) {
  const request = useRead(keys.resource(id, "presentation"), (api, signal) =>
    read(api.GET(route, { params: projectParams(id), signal })),
  );
  return (
    <Resource request={request}>
      {request.data && (
        <PresentationForm
          key={`${id}:${String(request.data.presentation_revision)}`}
          id={id}
          settings={request.data}
        />
      )}
    </Resource>
  );
}

function PresentationForm({
  id,
  settings,
}: {
  readonly id: string;
  readonly settings: Schema<"ProjectPresentation">;
}) {
  const t = useControlT();
  const { api, queries } = useUnlocked();
  const command = useCommand();
  const [values, setValues] = useState(settings);
  const [conflict, setConflict] = useState(false);
  const dirty = (Object.keys(settings) as (keyof typeof settings)[]).some(
    (field) => settings[field] !== values[field],
  );
  useUnsavedChanges(dirty);
  const locale = values.default_locale;
  const preview = hostedLoginCopy[locale];
  const [beforeApp, afterApp] = splitMessage(preview.signInTo, "application");
  return (
    <Section title={t("projectPresentation")} description={t("projectPresentationHelp")}>
      <form
        className="grid gap-5 lg:grid-cols-[1fr_17rem]"
        onSubmit={(event) => {
          event.preventDefault();
          if (!dirty || conflict) return;
          void command.run(async () => {
            const { presentation_revision, ...presentation } = values;
            try {
              await write(
                api.PUT(route, {
                  params: projectParams(id),
                  body: { ...presentation, expected_revision: presentation_revision },
                }),
              );
              await queries.invalidateQueries({ queryKey: keys.resource(id, "presentation") });
            } catch (error) {
              if (!(error instanceof ControlRequestError) || error.status !== 409) throw error;
              setConflict(true);
            }
          });
        }}
      >
        <fieldset disabled={command.busy} className="grid min-w-0 gap-4">
          <fieldset>
            <legend className="mb-2 text-sm font-medium">{t("presentationAccent")}</legend>
            <div className="flex flex-wrap gap-2">
              {(Object.keys(accents) as Schema<"AccentTheme">[]).map((accent) => (
                <label key={accent} className="cursor-pointer">
                  <input
                    type="radio"
                    name="accent"
                    className="peer sr-only"
                    checked={values.accent_theme === accent}
                    onChange={() => {
                      setValues((previous) => ({ ...previous, accent_theme: accent }));
                    }}
                  />
                  <span className="flex items-center gap-2 rounded-md border border-owl-border px-2 py-1 text-sm peer-checked:border-owl-border-strong peer-checked:bg-owl-sidebar peer-focus-visible:outline-2 peer-focus-visible:outline-owl-accent">
                    <span
                      data-theme={accent}
                      data-color-scheme="light"
                      className="size-3 rounded-full bg-owl-accent"
                      aria-hidden="true"
                    />
                    {t(accents[accent])}
                  </span>
                </label>
              ))}
            </div>
          </fieldset>
          <div className="grid gap-3 md:grid-cols-2">
            <Field label={t("presentationScheme")}>
              {(props) => (
                <Select
                  {...props}
                  options={Object.entries(schemes).map(([value, label]) => ({
                    value,
                    label: t(label),
                  }))}
                  value={values.color_scheme}
                  disabled={command.busy}
                  onValueChange={(value) => {
                    setValues((previous) => ({
                      ...previous,
                      color_scheme: value as keyof typeof schemes,
                    }));
                  }}
                />
              )}
            </Field>
            <Field label={t("presentationSurface")}>
              {(props) => (
                <Select
                  {...props}
                  options={Object.entries(surfaces).map(([value, label]) => ({
                    value,
                    label: t(label),
                  }))}
                  value={values.surface_style}
                  disabled={command.busy}
                  onValueChange={(value) => {
                    setValues((previous) => ({
                      ...previous,
                      surface_style: value as keyof typeof surfaces,
                    }));
                  }}
                />
              )}
            </Field>
            <Field label={t("presentationLocale")}>
              {(props) => (
                <Select
                  {...props}
                  options={locales}
                  value={locale}
                  disabled={command.busy}
                  onValueChange={(value) => {
                    setValues((previous) => ({
                      ...previous,
                      default_locale: value as Schema<"HostedLocale">,
                    }));
                  }}
                />
              )}
            </Field>
          </div>
          <Switch
            checked={values.show_powered_by}
            onCheckedChange={(checked) => {
              setValues((previous) => ({ ...previous, show_powered_by: checked }));
            }}
          >
            {t("presentationAttribution")}
          </Switch>
          <CommandError error={command.error} />
          {conflict ? (
            <>
              <InlineAlert tone="warning">{t("presentationConflict")}</InlineAlert>
              <Button
                className="justify-self-start"
                onClick={() =>
                  void command.run(async () => {
                    await queries.invalidateQueries(
                      { queryKey: keys.resource(id, "presentation") },
                      { throwOnError: true },
                    );
                  })
                }
              >
                {t("presentationReload")}
              </Button>
            </>
          ) : (
            <Button
              type="submit"
              variant="primary"
              busy={command.busy}
              disabled={!dirty}
              className="justify-self-start"
            >
              {t("presentationSave")}
            </Button>
          )}
        </fieldset>
        <div>
          <p className="mb-2 text-sm font-medium">{t("presentationPreview")}</p>
          <div
            dir={locale === "ar" ? "rtl" : "ltr"}
            lang={locale}
            data-theme={values.accent_theme}
            data-color-scheme={values.color_scheme}
            data-surface={values.surface_style}
            className="owl-locale-preview owl-technical-grid grid gap-3 rounded-lg border border-owl-border bg-owl-canvas p-5 text-owl-ink"
          >
            <div className="overflow-hidden rounded-lg border border-owl-border bg-owl-surface shadow-sm">
              <div className="h-[3px] bg-owl-accent" aria-hidden="true" />
              <div className="grid gap-3 p-4">
                <div className="text-sm font-semibold">
                  {beforeApp}
                  <bdi lang="en" className="whitespace-nowrap">
                    Example App
                  </bdi>
                  {afterApp}
                </div>
                <div className="rounded-md bg-owl-accent px-3 py-2 text-center text-xs font-semibold text-owl-accent-ink">
                  {preview.continueEmail}
                </div>
              </div>
            </div>
            {values.show_powered_by && (
              <div className="text-center text-xs text-owl-muted">{preview.securedBy}</div>
            )}
          </div>
        </div>
      </form>
    </Section>
  );
}
