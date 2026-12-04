import { useControlT } from "../i18n";
import { useEffect, useLayoutEffect, useRef } from "react";

import { OwlAuthMark } from "../../shared/brand/OwlAuthMark";
import { Button, Field, InlineAlert, LanguageSwitcher, PasswordInput } from "../../shared/ui";

import { useControlSession } from "./ControlSessionProvider";

export function LockedEntry() {
  const t = useControlT();
  const { state, unlock, lock } = useControlSession();
  const ref = useRef<HTMLInputElement>(null);
  const verifying = state.status === "verifying";
  useLayoutEffect(() => {
    const input = ref.current;
    if (input === null || verifying) return;
    if (state.status === "denied" || state.status === "unavailable") input.value = "";
    input.focus();
  }, [state.status, verifying]);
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
          <div className="mb-5 flex flex-wrap items-start justify-between gap-2">
            <div className="owl-plate-mark">
              <OwlAuthMark size={44} />
            </div>
            <LanguageSwitcher />
          </div>
          <p className="owl-marker-label">{t("controlPlane")}</p>
          <h1 className="mt-2 text-2xl font-semibold tracking-tight">{t("consoleName")}</h1>
          <p className="mt-2 text-sm text-owl-muted">{t("unlockIntro")}</p>
          {state.status === "checking" || state.status === "locking" ? (
            <p role="status" className="mt-6 text-sm text-owl-muted">
              {t(state.status === "checking" ? "checkingSession" : "lockingSession")}
            </p>
          ) : state.status === "lockFailed" ? (
            <div className="mt-6 space-y-3">
              <InlineAlert tone="danger">{t("lockFailed")}</InlineAlert>
              <Button onClick={lock}>{t("lockConsole")}</Button>
            </div>
          ) : (
            <form
              className="mt-6 grid gap-4"
              onSubmit={(event) => {
                event.preventDefault();
                const input = ref.current;
                if (!verifying && input !== null && input.value !== "") {
                  void unlock(input.value);
                }
              }}
            >
              <Field label={t("operatorKey")}>
                {(field) => (
                  <PasswordInput
                    {...field}
                    ref={ref}
                    required
                    autoComplete="off"
                    placeholder="owl_ctrl_v1_…"
                    disabled={verifying}
                  />
                )}
              </Field>
              {state.status === "networkError" && (
                <InlineAlert tone="danger">{t("unlockNetworkError")}</InlineAlert>
              )}
              {state.status === "unavailable" && (
                <InlineAlert tone="danger">{t("unlockFailed")}</InlineAlert>
              )}
              {state.status === "denied" && (
                <InlineAlert tone="danger">{t("verificationFailure")}</InlineAlert>
              )}
              <Button type="submit" variant="primary" busy={verifying} fullWidth>
                {t("unlockConsole")}
              </Button>
            </form>
          )}
        </section>
        <p className="mt-4 text-center font-mono text-[11px] text-owl-subtle">
          {t("operatorKeyNotice")}
        </p>
      </div>
    </main>
  );
}
