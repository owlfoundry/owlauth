import { fireEvent, render, screen } from "@testing-library/react";
import { useState } from "react";

import { compactStringList, StringListField, validateStringList } from "./StringListField";

function List({ initialValue }: { readonly initialValue: string[] }) {
  const [value, setValue] = useState(initialValue);
  return (
    <StringListField
      label="Domains"
      itemLabel="Domain"
      value={value}
      onChange={setValue}
      validateItem={(item) => (item.includes(".") ? undefined : "Enter a complete domain.")}
    />
  );
}

it("splits multi-line paste while preserving unselected content", () => {
  render(<List initialValue={["alpha.example", "last.example"]} />);
  const first = screen.getByRole<HTMLInputElement>("textbox", { name: "Domain 1" });
  first.setSelectionRange(0, 5);
  fireEvent.paste(first, { clipboardData: { getData: () => "  one.example\r\ntwo\r\n\n" } });
  expect(first).toHaveValue("one.example");
  expect(screen.getByRole("textbox", { name: "Domain 2" })).toHaveValue("two.example");
  expect(screen.getByRole("textbox", { name: "Domain 3" })).toHaveValue("last.example");
});

it("adds and removes rows with labeled controls and links each error to its input", () => {
  render(<List initialValue={["one.example", " one.example ", "bad"]} />);
  const second = screen.getByRole("textbox", { name: "Domain 2" });
  expect(second).toHaveAttribute("aria-invalid", "true");
  expect(second).toHaveAccessibleDescription("This value is already listed.");
  expect(screen.getByRole("textbox", { name: "Domain 3" })).toHaveAccessibleDescription(
    "Enter a complete domain.",
  );
  const add = screen.getByRole("button", { name: "Add value" });
  fireEvent.click(screen.getByRole("button", { name: "Remove Domain 2" }));
  expect(add).toHaveFocus();
  expect(screen.getByRole("textbox", { name: "Domain 2" })).toHaveValue("bad");
  fireEvent.click(add);
  expect(screen.getByRole("textbox", { name: "Domain 3" })).toHaveValue("");
});

it("trims and omits blank entries without silently discarding duplicates", () => {
  expect(compactStringList(["", "   ", " a ", "a"])).toEqual(["a", "a"]);
  expect(validateStringList([" ", "a", " a "])).toEqual([
    undefined,
    undefined,
    "This value is already listed.",
  ]);
});
