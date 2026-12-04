import { fireEvent, render, screen } from "@testing-library/react";
import { LocaleProvider } from "../../shared/i18n";
import { LanguageSwitcher } from "../../shared/ui";
import { DocsLink } from "./DocsLink";

it("selects the reviewed guide and anchor by locale without forwarding a referrer", () => {
  render(
    <LocaleProvider>
      <LanguageSwitcher />
      <DocsLink topic="google">Google setup</DocsLink>
    </LocaleProvider>,
  );
  const link = screen.getByRole("link", { name: "Google setup" });
  expect(link).toHaveAttribute(
    "href",
    "https://owlauth-docs.owlfoundry.org/guide/providers#google",
  );
  expect(link).toHaveAttribute("target", "_blank");
  expect(link).toHaveAttribute("rel", "noopener noreferrer");
  fireEvent.click(screen.getByRole("button", { name: "中文" }));
  expect(link).toHaveAttribute(
    "href",
    "https://owlauth-docs.owlfoundry.org/zh/guide/providers#google",
  );
});
