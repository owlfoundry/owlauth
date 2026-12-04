import { act, fireEvent, render, screen } from "@testing-library/react";
import { vi } from "vitest";

import { CopyValue } from "./CopyValue";

const writeText = vi.fn<(value: string) => Promise<void>>();
let clipboardDescriptor: PropertyDescriptor | undefined;
beforeEach(() => {
  clipboardDescriptor = Object.getOwnPropertyDescriptor(navigator, "clipboard");
  Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText } });
  writeText.mockReset();
});
afterEach(() => {
  if (clipboardDescriptor === undefined) Reflect.deleteProperty(navigator, "clipboard");
  else Object.defineProperty(navigator, "clipboard", clipboardDescriptor);
});

it("copies the complete value and announces confirmation", async () => {
  writeText.mockResolvedValue(undefined);
  render(<CopyValue value="project-00001" displayValue="project…" label="Copy project ID" />);
  expect(screen.getByText("project…")).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Copy project ID" }));
  expect(writeText).toHaveBeenCalledWith("project-00001");
  expect(await screen.findByText("Copied to clipboard.")).toHaveAttribute("role", "status");
});

it("restores the copy indicator 1.8 seconds after confirmation", async () => {
  vi.useFakeTimers();
  try {
    writeText.mockResolvedValue(undefined);
    render(<CopyValue value="id" label="Copy ID" size="xs" />);
    const button = screen.getByRole("button", { name: "Copy ID" });
    await act(async () => {
      fireEvent.click(button);
      await Promise.resolve();
    });
    expect(button).toHaveAttribute("title", "Copied to clipboard.");
    act(() => {
      vi.advanceTimersByTime(1799);
    });
    expect(button).toHaveAttribute("title", "Copied to clipboard.");
    act(() => {
      vi.advanceTimersByTime(1);
    });
    expect(button).toHaveAttribute("title", "Copy ID");
  } finally {
    vi.useRealTimers();
  }
});

it("gives a visible fallback when the clipboard is unavailable", async () => {
  writeText.mockRejectedValue(new Error("Permission denied"));
  render(<CopyValue value="project-00001" displayValue="project…" />);
  expect(screen.queryByText("project-00001")).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Copy value" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Select and copy the value manually");
  expect(screen.getByText("project-00001")).toBeVisible();
});
