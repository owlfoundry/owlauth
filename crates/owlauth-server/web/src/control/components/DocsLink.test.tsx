import { fireEvent, render, screen } from "@testing-library/react";
import { LocaleProvider } from "../../shared/i18n";
import { LanguageSwitcher } from "../../shared/ui";
import { DocsLink } from "./DocsLink";

it("selects the reviewed guide and anchor by locale without forwarding a referrer", () => {
  render(
    <LocaleProvider initial="en" onChange={() => undefined}>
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
  fireEvent.change(screen.getByRole("combobox", { name: "Language" }), {
    target: { value: "zh-CN" },
  });
  expect(link).toHaveAttribute(
    "href",
    "https://owlauth-docs.owlfoundry.org/zh/guide/providers#google",
  );
  fireEvent.change(screen.getByRole("combobox", { name: "语言" }), { target: { value: "zh-TW" } });
  expect(link).toHaveAttribute(
    "href",
    "https://owlauth-docs.owlfoundry.org/zh/guide/providers#google",
  );
  fireEvent.change(screen.getByRole("combobox", { name: "語言" }), { target: { value: "ja" } });
  expect(link).toHaveAttribute(
    "href",
    "https://owlauth-docs.owlfoundry.org/guide/providers#google",
  );
});
