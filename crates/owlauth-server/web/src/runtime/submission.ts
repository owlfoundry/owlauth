import { useRef, useState } from "react";

import { requestMessage } from "./client";

/** Keep the current view mounted on failure and prevent overlapping commands from it. */
export function useSubmission() {
  const lock = useRef(false);
  const [pending, setPending] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  function submit(
    name: string,
    action: () => Promise<void>,
    message: string | ((cause: unknown) => string),
  ) {
    if (lock.current) return;
    lock.current = true;
    setError(null);
    setPending(name);
    void (async () => {
      try {
        await action();
      } catch (cause) {
        setError(typeof message === "string" ? requestMessage(cause, message) : message(cause));
      } finally {
        lock.current = false;
        setPending(null);
      }
    })();
  }

  return {
    pending,
    error,
    submit,
    clearError: () => {
      setError(null);
    },
  };
}
