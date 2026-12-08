import { fireEvent, render, screen } from "@testing-library/react";
import { LocaleProvider } from "../../../shared/i18n";
import { ProviderDiagnostics } from "./ProviderDiagnostics";

it("shows the actionable failure and the discovered metadata", () => {
  render(
    <LocaleProvider initial="en" onChange={() => undefined}>
      <ProviderDiagnostics
        result={{
          issuer: "https://issuer.example/tenant",
          allowed: false,
          oidc: {
            issuer: "https://issuer.example/tenant",
            endpoints: [
              {
                kind: "token",
                url: "https://issuer.example/token",
                origin: "https://issuer.example",
              },
            ],
            signing_algorithms: ["RS256", "ES256"],
            token_auth_methods: ["client_secret_basic"],
            pkce_metadata: "omitted",
            has_userinfo: false,
          },
          diagnostics: [{ stage: "discovery", reason: "pkce_metadata_omitted" }],
        }}
      />
    </LocaleProvider>,
  );
  expect(screen.getByText("Preflight checks failed. Review the diagnostics below.")).toBeVisible();
  expect(screen.getByText(/Verify that the provider enforces S256/u)).toBeVisible();
  expect(screen.getByText("Metadata omitted")).toBeVisible();
  expect(screen.getByText("RS256, ES256")).toBeVisible();
  expect(screen.getByText("client_secret_basic")).toBeVisible();
  expect(screen.getByText("https://issuer.example/token")).toBeVisible();
  expect(screen.getByText("No UserInfo endpoint advertised.")).toBeVisible();
});

it("accepts legacy preflight results and keeps successful metadata collapsible", () => {
  const { rerender } = render(
    <LocaleProvider initial="en" onChange={() => undefined}>
      <ProviderDiagnostics result={{ issuer: "https://issuer.example", allowed: true }} />
    </LocaleProvider>,
  );
  expect(screen.getByText("Preflight checks passed.")).toBeVisible();
  expect(screen.queryByText("Discovered OIDC metadata")).not.toBeInTheDocument();
  rerender(
    <LocaleProvider initial="en" onChange={() => undefined}>
      <ProviderDiagnostics
        result={{
          issuer: "https://issuer.example",
          allowed: true,
          oidc: {
            issuer: "https://issuer.example",
            endpoints: [],
            signing_algorithms: ["EdDSA"],
            token_auth_methods: ["client_secret_post"],
            pkce_metadata: "s256",
            has_userinfo: true,
          },
        }}
      />
    </LocaleProvider>,
  );
  const summary = screen.getByText("Discovered OIDC metadata");
  expect(summary.closest("details")).not.toHaveAttribute("open");
  fireEvent.click(summary);
});
