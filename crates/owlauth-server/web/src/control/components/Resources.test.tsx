import { fireEvent, render, screen } from "@testing-library/react";
import { vi } from "vitest";

import { Resource } from "./Resources";

it("keeps stale content and an unsaved input mounted when a background refresh fails", () => {
  const refetch = vi.fn(() => Promise.resolve());
  const request = { data: { name: "Saved name" }, isPending: false, error: null, refetch };
  const form = <input aria-label="Name" defaultValue={request.data.name} />;
  const { rerender } = render(<Resource request={request}>{form}</Resource>);
  const input = screen.getByRole("textbox", { name: "Name" });
  fireEvent.change(input, { target: { value: "Unsaved draft" } });

  const error = new Error("private upstream failure");
  rerender(<Resource request={{ ...request, error }}>{form}</Resource>);
  expect(screen.getByRole("alert")).toHaveTextContent("Showing the last loaded data.");
  expect(screen.getByRole("alert")).not.toHaveTextContent(error.message);
  expect(screen.getByRole("textbox", { name: "Name" })).toBe(input);
  expect(input).toHaveValue("Unsaved draft");
  fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
  expect(refetch).toHaveBeenCalledOnce();

  rerender(<Resource request={request}>{form}</Resource>);
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  expect(screen.getByRole("textbox", { name: "Name" })).toBe(input);
  expect(input).toHaveValue("Unsaved draft");
});

it("shows only the retry alert on an initial failure without data", () => {
  const refetch = vi.fn(() => Promise.resolve());
  render(
    <Resource request={{ data: undefined, isPending: false, error: new Error(), refetch }}>
      <input aria-label="Name" />
    </Resource>,
  );
  expect(screen.getByRole("alert")).not.toHaveTextContent("Showing the last loaded data.");
  expect(screen.queryByRole("textbox", { name: "Name" })).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Refresh" })).toBeEnabled();
});
