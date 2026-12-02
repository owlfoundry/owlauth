import { useEffect, useRef } from "react";

import { OwlAuthMark } from "../../shared/brand/OwlAuthMark";
import { Button, Field, InlineAlert, PasswordInput } from "../../shared/ui";
import { verificationFailure } from "../api/client";
import { useControlSession } from "./ControlSessionProvider";

export function LockedEntry() {
  const { state, unlock } = useControlSession();
  const ref = useRef<HTMLInputElement>(null);
  const verifying = state.status === "verifying";
  useEffect(() => {
    if (!verifying) ref.current?.focus();
  }, [verifying]);
  useEffect(() => {
    const clearInput = () => {
      if (ref.current !== null) ref.current.value = "";
    };
    const show = (event: PageTransitionEvent) => {
      if (event.persisted) clearInput();
    };
    window.addEventListener("pagehide", clearInput);
    window.addEventListener("pageshow", show);
    return () => {
      window.removeEventListener("pagehide", clearInput);
      window.removeEventListener("pageshow", show);
    };
  }, []);
  return (
    <main className="owl-technical-grid grid min-h-dvh place-items-center p-5">
      <div className="w-full max-w-[26rem]">
        <section className="rounded-lg border border-owl-border bg-owl-surface p-7 shadow-[0_12px_32px_-12px_rgb(19_32_28/0.12)] sm:p-8">
          <div className="owl-plate-mark mb-5">
            <OwlAuthMark size={44} />
          </div>
          <p className="owl-marker-label">Control Plane</p>
          <h1 className="mt-2 text-2xl font-semibold tracking-tight">OwlAuth Console</h1>
          <p className="mt-2 text-sm text-owl-muted">
            Enter the deployment operator API key to continue.
          </p>
          <form
            className="mt-6 grid gap-4"
            onSubmit={(event) => {
              event.preventDefault();
              const input = ref.current;
              if (!verifying && input !== null && input.value !== "") {
                const key = input.value;
                input.value = "";
                void unlock(key);
              }
            }}
          >
            <Field label="Operator API key">
              {(field) => (
                <PasswordInput
                  {...field}
                  ref={ref}
                  required
                  autoComplete="off"
                  disabled={verifying}
                />
              )}
            </Field>
            {state.status === "denied" && (
              <InlineAlert tone="danger">{verificationFailure}</InlineAlert>
            )}
            <Button type="submit" variant="primary" busy={verifying} fullWidth>
              Unlock console
            </Button>
          </form>
        </section>
        <p className="mt-4 text-center font-mono text-[11px] text-owl-subtle">
          Key stays in active page memory only and clears on exit or reload.
        </p>
      </div>
    </main>
  );
}
