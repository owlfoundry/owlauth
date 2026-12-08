import { fireEvent, render, screen } from "@testing-library/react";
import { StrictMode } from "react";
import { vi } from "vitest";

import { ConfirmDialog, ModalDialog, SideSheet } from "./Dialog";

// jsdom does not implement the top layer or native dialog methods.
for (const [name, value] of Object.entries({
  showModal(this: HTMLDialogElement) {
    this.open = true;
    this.querySelector<HTMLElement>("button:not(:disabled), input:not(:disabled)")?.focus();
  },
  close(this: HTMLDialogElement) {
    this.open = false;
  },
})) {
  Object.defineProperty(HTMLDialogElement.prototype, name, { configurable: true, value });
}

afterEach(() => vi.restoreAllMocks());

it("opens natively in StrictMode, prevents uncontrolled cancellation and restores focus", () => {
  const close = vi.fn();
  const ui = (open: boolean) => (
    <StrictMode>
      <button type="button">Launch</button>
      <ModalDialog
        open={open}
        title="Edit policy"
        description="Changes are not yet saved"
        onClose={close}
      >
        Body
      </ModalDialog>
    </StrictMode>
  );
  const { rerender } = render(ui(false));
  const launch = screen.getByRole("button", { name: "Launch" });
  launch.focus();
  rerender(ui(true));
  const dialog = screen.getByRole("dialog", { name: "Edit policy" });
  expect(dialog).toHaveAccessibleDescription("Changes are not yet saved");
  expect(dialog).toHaveAttribute("open");
  expect(dialog).not.toHaveAttribute("data-flush");
  expect(fireEvent(dialog, new Event("cancel", { cancelable: true }))).toBe(false);
  expect(close).toHaveBeenCalledOnce();
  rerender(ui(false));
  expect(dialog).not.toHaveAttribute("open");
  expect(launch).toHaveFocus();
});

it("distinguishes a backdrop click from a drag and respects dismissible on both paths", () => {
  const close = vi.fn();
  const ui = (dismissible: boolean) => (
    <ModalDialog open title="Preferences" onClose={close} dismissible={dismissible}>
      Settings
    </ModalDialog>
  );
  const { rerender } = render(ui(false));
  const dialog = screen.getByRole("dialog");
  vi.spyOn(dialog, "getBoundingClientRect").mockReturnValue(new DOMRect(20, 20, 100, 100));
  const outside = { clientX: 10, clientY: 10 };
  const backdropClick = () => {
    fireEvent.mouseDown(dialog, outside);
    fireEvent.click(dialog, outside);
  };
  fireEvent(dialog, new Event("cancel", { cancelable: true }));
  backdropClick();
  expect(close).not.toHaveBeenCalled();
  expect(screen.queryByRole("button", { name: "Close dialog" })).not.toBeInTheDocument();
  rerender(ui(true));
  fireEvent.mouseDown(screen.getByText("Settings"), { clientX: 50, clientY: 50 });
  fireEvent.click(dialog, outside);
  expect(close).not.toHaveBeenCalled();
  backdropClick();
  expect(close).toHaveBeenCalledOnce();
});

it("renders drawer variants as native modal dialogs", () => {
  const close = vi.fn();
  const { rerender } = render(
    <SideSheet open title="Navigation" side="start" size="lg" onClose={close} />,
  );
  const drawer = screen.getByRole("dialog", { name: "Navigation" });
  expect(drawer).toHaveAttribute("data-side", "start");
  expect(drawer).toHaveAttribute("data-size", "lg");
  expect(drawer).not.toHaveAttribute("data-flush");
  rerender(<SideSheet open title="Navigation" side="start" size="lg" flush onClose={close} />);
  expect(drawer).toHaveAttribute("data-flush", "true");
});

it("requires an exact value, prevents duplicate confirmation while busy, and resets on reopen", () => {
  const close = vi.fn();
  const confirm = vi.fn();
  const ui = (open: boolean, busy = false) => (
    <ConfirmDialog
      open={open}
      title="Delete project"
      destructive
      confirmLabel="Delete"
      requireText="Project-A"
      busy={busy}
      onClose={close}
      onConfirm={confirm}
    />
  );
  const { rerender } = render(ui(true));
  const input = screen.getByRole("textbox", { name: "Confirmation text" });
  const button = screen.getByRole("button", { name: "Delete" });
  fireEvent.change(input, { target: { value: "Project-A " } });
  expect(button).toBeDisabled();
  fireEvent.change(input, { target: { value: "Project-A" } });
  fireEvent.click(button);
  expect(confirm).toHaveBeenCalledOnce();
  rerender(ui(true, true));
  fireEvent.click(button);
  fireEvent(screen.getByRole("dialog"), new Event("cancel", { cancelable: true }));
  expect(button).toBeDisabled();
  expect(button).toHaveAttribute("aria-busy", "true");
  expect(confirm).toHaveBeenCalledOnce();
  expect(close).not.toHaveBeenCalled();
  rerender(ui(false));
  rerender(ui(true));
  expect(screen.getByRole("textbox")).toHaveValue("");
  expect(screen.getByRole("button", { name: "Delete" })).toBeDisabled();
});
