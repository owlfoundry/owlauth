import { fireEvent, render, screen } from "@testing-library/react";
import { vi } from "vitest";
import { Field, PasswordInput } from "./Field";
import { Select } from "./Select";

it("navigates options with virtual focus and submits the chosen value without a native select", () => {
  const onValueChange = vi.fn();
  render(
    <form aria-label="SMTP settings">
      <Field label="TLS mode">
        {(field) => (
          <Select
            {...field}
            name="tls"
            defaultValue="tls"
            options={[
              { value: "tls", label: "Implicit TLS" },
              { value: "starttls", label: "STARTTLS", detail: "Port 587" },
            ]}
            onValueChange={onValueChange}
          />
        )}
      </Field>
      <button type="button">Outside</button>
    </form>,
  );
  const trigger = screen.getByRole("combobox", { name: "TLS mode" });
  fireEvent.keyDown(trigger, { key: "ArrowDown" });
  expect(screen.getByRole("option", { name: "Implicit TLS" })).toHaveAttribute(
    "aria-selected",
    "true",
  );
  fireEvent.keyDown(trigger, { key: "End" });
  expect(trigger).toHaveAttribute(
    "aria-activedescendant",
    screen.getByRole("option", { name: "STARTTLS Port 587" }).id,
  );
  fireEvent.keyDown(trigger, { key: "Enter" });
  expect(trigger).toHaveFocus();
  expect(trigger).toHaveTextContent("STARTTLS");
  expect(trigger).toHaveTextContent("Port 587");
  expect(onValueChange).toHaveBeenCalledExactlyOnceWith("starttls");
  const form = screen.getByRole<HTMLFormElement>("form", { name: "SMTP settings" });
  expect(new FormData(form).get("tls")).toBe("starttls");
  expect(form.querySelector("select")).toBeNull();
  fireEvent.keyDown(trigger, { key: " " });
  fireEvent.keyDown(trigger, { key: "Home" });
  fireEvent.keyDown(trigger, { key: "Escape" });
  expect(trigger).toHaveAttribute("aria-expanded", "false");
  expect(trigger).toHaveTextContent("STARTTLS");
  fireEvent.click(trigger);
  fireEvent.pointerDown(screen.getByRole("button", { name: "Outside" }));
  expect(screen.queryByRole("listbox")).not.toBeInTheDocument();
});

it.each([
  { height: 200, limit: "max-h-32", position: "absolute" },
  { height: 135, limit: "max-h-40", position: "relative" },
])(
  "fits the menu and footer within a short navigation drawer ($height px)",
  ({ height, limit, position }) => {
    render(
      <div data-select-viewport="" data-testid="navigation">
        <Select
          aria-label="Project"
          options={[{ value: "p1", label: "Project one" }]}
          footer={<a href="/">View all projects</a>}
        />
      </div>,
    );
    const trigger = screen.getByRole("combobox", { name: "Project" });
    const drawer = screen.getByTestId("navigation");
    vi.spyOn(drawer, "getBoundingClientRect").mockReturnValue(new DOMRect(0, 0, 220, height));
    vi.spyOn(trigger, "getBoundingClientRect").mockReturnValue(new DOMRect(0, 20, 220, 42));
    fireEvent.click(trigger);
    expect(screen.getByRole("listbox").parentElement).toHaveClass(position, limit);
    expect(screen.getByRole("link", { name: "View all projects" }).parentElement).toHaveClass(
      "shrink-0",
    );
  },
);

it("shows and hides a password without losing the typed content", () => {
  render(<Field label="Client Secret">{(field) => <PasswordInput {...field} />}</Field>);
  const input = screen.getByLabelText("Client Secret");
  fireEvent.change(input, { target: { value: "fixture-secret" } });
  expect(input).toHaveAttribute("type", "password");
  fireEvent.click(screen.getByRole("button", { name: "Show password" }));
  expect(input).toHaveAttribute("type", "text");
  expect(input).toHaveValue("fixture-secret");
  fireEvent.click(screen.getByRole("button", { name: "Hide password" }));
  expect(input).toHaveAttribute("type", "password");
});
