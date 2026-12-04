import { useControlT } from "../../i18n";
import { Checkbox, StringListField } from "../../../shared/ui";
import type { Schema } from "../../api/client";

export type ConfigurationFields = Pick<
  Schema<"ApplicationConfiguration">,
  "allowed_origins" | "projection_fields" | "redirect_uris"
>;
export const emptyConfiguration: ConfigurationFields = {
  allowed_origins: [],
  redirect_uris: [],
  projection_fields: [],
};

const projectionFields = [
  ["display_name", "displayName", "profileDisplayNameHelp"],
  ["picture_url", "pictureUrl", "profilePictureHelp"],
  ["locale", "locale", "profileLocaleHelp"],
  ["verified_email", "verifiedEmail", "profileEmailHelp"],
] as const;

export function ApplicationFields({
  value,
  onChange,
  disabled = false,
}: {
  readonly value: ConfigurationFields;
  readonly onChange: (value: ConfigurationFields) => void;
  readonly disabled?: boolean;
}) {
  const t = useControlT();
  return (
    <fieldset className="grid gap-4" disabled={disabled}>
      <StringListField
        label={t("allowedOrigins")}
        itemLabel={t("origin")}
        description={t("allowedApplicationOriginsHelp")}
        placeholders={["https://app.example.com", "http://localhost:3000"]}
        value={value.allowed_origins}
        onChange={(items) => {
          onChange({ ...value, allowed_origins: items });
        }}
      />
      <StringListField
        label={t("redirectUris")}
        itemLabel={t("redirectUri")}
        description={t("redirectUriHelp")}
        placeholders={["https://app.example.com/auth/callback"]}
        value={value.redirect_uris}
        onChange={(items) => {
          onChange({ ...value, redirect_uris: items });
        }}
      />
      <fieldset className="grid gap-2">
        <legend className="mb-2 text-sm font-semibold">{t("projectionFields")}</legend>
        <p className="text-sm text-owl-muted">{t("profileFieldsHelp")}</p>
        {projectionFields.map(([field, label, help]) => (
          <label className="flex items-center gap-2 text-sm" key={field}>
            <Checkbox
              checked={value.projection_fields.includes(field)}
              onChange={(event) => {
                const fields = event.target.checked
                  ? [...value.projection_fields, field]
                  : value.projection_fields.filter((key) => key !== field);
                onChange({ ...value, projection_fields: fields });
              }}
            />
            <span>
              {t(label)} <small className="block text-owl-muted">{t(help)}</small>
            </span>
          </label>
        ))}
      </fieldset>
    </fieldset>
  );
}
