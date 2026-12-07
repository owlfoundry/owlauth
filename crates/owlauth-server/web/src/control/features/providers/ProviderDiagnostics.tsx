import type { Schema } from "../../api/client";
import { useControlT } from "../../i18n";
import type { ControlMessageKey } from "../../i18n";
import { InlineAlert } from "../../../shared/ui";

const endpointLabels = {
  authorization: "oidcStageAuthorization",
  token: "oidcStageToken",
  jwks: "oidcStageJwks",
  userinfo: "oidcStageUserinfo",
} satisfies Record<Schema<"ProviderEndpointKind">, ControlMessageKey>;

const stageLabels = {
  ...endpointLabels,
  discovery: "oidcStageDiscovery",
  configuration: "oidcStageConfiguration",
} satisfies Record<Schema<"ProviderPreflightStage">, ControlMessageKey>;

const reasonLabels = {
  invalid_configuration: "oidcInvalidConfiguration",
  blocked_egress: "oidcBlockedEgress",
  upstream_unavailable: "oidcUpstreamUnavailable",
  invalid_discovery: "oidcInvalidDiscovery",
  issuer_mismatch: "oidcIssuerMismatch",
  authorization_code_unsupported: "oidcCodeUnsupported",
  no_supported_signing_algorithm: "oidcNoSigningAlgorithm",
  pkce_metadata_omitted: "oidcPkceOmitted",
  pkce_s256_unsupported: "oidcNoS256",
  token_auth_method_unsupported: "oidcTokenAuthUnsupported",
  invalid_signing_keys: "oidcInvalidSigningKeys",
  no_supported_signing_key: "oidcNoSigningKey",
} satisfies Record<Schema<"ProviderPreflightReason">, ControlMessageKey>;

const pkceLabels = {
  s256: "oidcPkceAdvertised",
  omitted: "oidcPkceNotAdvertised",
  unsupported: "oidcPkceNotSupported",
} satisfies Record<Schema<"ProviderPkceMetadata">, ControlMessageKey>;

export function ProviderDiagnostics({
  result,
}: {
  readonly result: Schema<"ProviderPreflightResult">;
}) {
  const t = useControlT();
  const metadata = result.oidc;
  return (
    <div className="grid gap-3">
      <InlineAlert tone={result.allowed ? "success" : "warning"}>
        {t(result.allowed ? "preflightPassed" : "preflightFailed")}
      </InlineAlert>
      {(result.diagnostics ?? []).length > 0 && (
        <ul className="grid gap-1 rounded-md border border-owl-border px-3 py-2 text-sm">
          {(result.diagnostics ?? []).map(({ stage, reason }) => (
            <li key={`${stage}:${reason}`}>
              <strong>{t(stageLabels[stage])}:</strong> {t(reasonLabels[reason])}
            </li>
          ))}
        </ul>
      )}
      {metadata != null && (
        <details className="min-w-0 rounded-md border border-owl-border p-3" open={!result.allowed}>
          <summary className="cursor-pointer text-sm font-medium">
            {t("oidcDiscoveredMetadata")}
          </summary>
          <dl className="mt-3 grid gap-2 text-xs">
            <div>
              <dt className="font-semibold">{t("issuerUrl")}</dt>
              <dd>
                <code className="break-all">{metadata.issuer}</code>
              </dd>
            </div>
            <div>
              <dt className="font-semibold">{t("oidcSigningAlgorithms")}</dt>
              <dd>{metadata.signing_algorithms.join(", ") || "—"}</dd>
            </div>
            <div>
              <dt className="font-semibold">{t("oidcTokenAuth")}</dt>
              <dd>{metadata.token_auth_methods.join(", ") || "—"}</dd>
            </div>
            <div>
              <dt className="font-semibold">{t("oidcPkcePolicy")}</dt>
              <dd>{t(pkceLabels[metadata.pkce_metadata])}</dd>
            </div>
            {!metadata.has_userinfo && <div>{t("oidcNoUserinfo")}</div>}
            {metadata.endpoints.map(({ kind, url, origin }) => (
              <div key={kind}>
                <dt className="font-semibold">{t(endpointLabels[kind])}</dt>
                <dd>
                  <code className="break-all" title={origin}>
                    {url}
                  </code>
                </dd>
              </div>
            ))}
          </dl>
        </details>
      )}
    </div>
  );
}
