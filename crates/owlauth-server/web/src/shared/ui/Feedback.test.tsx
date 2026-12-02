import { fireEvent, render, screen } from "@testing-library/react";
import { vi } from "vitest";

import { InlineAlert, StatusBadge, ToastViewport } from "./Feedback";
import type { Toast } from "./Feedback";

it("keeps server status labels distinct and exposes appropriate live roles", () => {
  render(
    <>
      <StatusBadge label="pending_activation" tone="warning" />
      <StatusBadge label="pending_delivery" tone="warning" />
      <InlineAlert tone="danger" title="Access denied">
        <p>Verify operator credentials.</p>
      </InlineAlert>
      <InlineAlert tone="success" title="Settings saved" />
    </>,
  );
  expect(screen.getByText("pending_activation")).toBeVisible();
  expect(screen.getByText("pending_delivery")).toBeVisible();
  expect(screen.getByRole("alert")).toHaveTextContent("Verify operator credentials.");
  expect(screen.getByRole("status")).toHaveTextContent("Settings saved");
});

it("caps the displayed stack and cleans up timers when toasts leave or unmount", () => {
  vi.useFakeTimers();
  try {
    const toasts: Toast[] = Array.from({ length: 5 }, (_, index) => ({
      id: `t${String(index)}`,
      title: `Toast ${String(index)}`,
      durationMs: index === 1 ? null : 100,
    }));
    const onDismiss = vi.fn();
    const { rerender, unmount } = render(<ToastViewport toasts={toasts} onDismiss={onDismiss} />);
    expect(screen.getAllByRole("listitem")).toHaveLength(4);
    expect(screen.queryByText("Toast 4")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Dismiss Toast 1" }));
    expect(onDismiss).toHaveBeenLastCalledWith("t1");
    rerender(<ToastViewport toasts={toasts.slice(2, 3)} onDismiss={onDismiss} />);
    vi.advanceTimersByTime(100);
    expect(onDismiss.mock.calls).toEqual([["t1"], ["t2"]]);
    unmount();
    expect(vi.getTimerCount()).toBe(0);
  } finally {
    vi.useRealTimers();
  }
});
