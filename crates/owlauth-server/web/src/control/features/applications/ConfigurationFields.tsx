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
  ["display_name", "displayName"],
  ["picture_url", "pictureUrl"],
  ["locale", "locale"],
  ["verified_email", "verifiedEmail"],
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
        value={value.allowed_origins}
        onChange={(items) => {
          onChange({ ...value, allowed_origins: items });
        }}
      />
      <StringListField
        label={t("redirectUris")}
        itemLabel={t("redirectUri")}
        description={t("redirectUriHelp")}
        value={value.redirect_uris}
        onChange={(items) => {
          onChange({ ...value, redirect_uris: items });
        }}
      />
      <fieldset className="grid gap-2">
        <legend className="mb-2 text-sm font-semibold">{t("projectionFields")}</legend>
        {projectionFields.map(([field, label]) => (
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
            {t(label)}
          </label>
        ))}
      </fieldset>
    </fieldset>
  );
}
