import { useRef, useState } from "react";

import { runtimeErrorKey } from "./errors";
import { useRuntimeT } from "./i18n";
import type { RuntimeMessageKey } from "./i18n";

/** Keep the current view mounted on failure and prevent overlapping commands from it. */
export function useSubmission(canSubmit?: () => boolean) {
  const t = useRuntimeT();
  const lock = useRef(false);
  const [pending, setPending] = useState<string | null>(null);
  const [error, setError] = useState<RuntimeMessageKey | null>(null);

  function submit(
    name: string,
    action: () => Promise<void>,
    message: RuntimeMessageKey | ((cause: unknown) => RuntimeMessageKey),
  ) {
    if (lock.current || canSubmit?.() === false) return;
    lock.current = true;
    setError(null);
    setPending(name);
    void (async () => {
      try {
        await action();
      } catch (cause) {
        setError(typeof message === "string" ? runtimeErrorKey(cause, message) : message(cause));
      } finally {
        lock.current = false;
        setPending(null);
      }
    })();
  }

  return {
    pending,
    error: error === null ? null : t(error),
    submit,
    clearError: () => {
      setError(null);
    },
  };
}
