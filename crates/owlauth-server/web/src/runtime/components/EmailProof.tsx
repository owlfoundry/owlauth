import { useLocale } from "../../shared/i18n";
import type { Locale } from "../../shared/i18n/locale";
import { useRuntimeT } from "../i18n";
import type { ReactNode } from "react";
import { ArrowLeft, Mail } from "lucide-react";
import { useEffect, useId, useState } from "react";

import type { components } from "../../generated/runtime-openapi";
import { Button, Field, InlineAlert, Input, Timestamp } from "../../shared/ui";
import { isTimestamp, isUuid } from "../bootstrap";
import { splitMessage } from "../../shared/i18n/messages";
import { hasHttpStatus, identityErrorKey, runtimeErrorKey } from "../errors";
import type { RuntimeMessageKey } from "../i18n";
import { useSubmission } from "../submission";
import { useHeadingFocus } from "./HostedShell";
import { LastUsedBadge } from "./LastUsedBadge";

type Mode = components["schemas"]["EmailProofMode"];
type Challenge = components["schemas"]["EmailChallengeResponse"];
type EmailStep =
  { kind: "email-entry" } | { kind: "email-otp" | "email-magic-sent"; challenge: Challenge };

interface EmailProofProps {
  readonly modes: readonly Mode[];
  readonly defaultMode?: Mode | undefined;
  readonly lastUsedBadge?: string | undefined;
  readonly purpose: "login" | "identity";
  readonly onBack?: () => void;
  readonly entryBefore?: ReactNode;
  readonly visible?: boolean;
  readonly sharedSubmission?: ReturnType<typeof useSubmission>;
  readonly createChallenge: (email: string, method: Mode, lang: Locale) => Promise<Challenge>;
  readonly verifyCode: (challengeId: string, code: string) => Promise<void>;
}

const resendDelay = 30_000;

function validEmail(value: string): boolean {
  const match = /^([^\s@<>]+)@([^\s@<>]+)$/u.exec(value);
  return (
    value.length <= 254 &&
    /^[\x21-\x7e]+$/u.test(value) &&
    match?.[1] !== undefined &&
    match[1].length <= 64
  );
}

export function EmailProof({
  modes,
  defaultMode,
  lastUsedBadge,
  purpose,
  onBack,
  entryBefore,
  visible = true,
  sharedSubmission,
  createChallenge,
  verifyCode,
}: EmailProofProps) {
  const t = useRuntimeT();
  const { locale } = useLocale();
  const [step, setStep] = useState<EmailStep>({ kind: "email-entry" });
  const [mode, setMode] = useState<Mode>(() =>
    defaultMode !== undefined && modes.includes(defaultMode)
      ? defaultMode
      : modes.includes("otp")
        ? "otp"
        : "magic_link",
  );
  const [email, setEmail] = useState("");
  const [code, setCode] = useState("");
  const [fieldError, setFieldError] = useState<RuntimeMessageKey | undefined>();
  const [resendAt, setResendAt] = useState(0);
  const [remaining, setRemaining] = useState(0);
  const [sentMode, setSentMode] = useState<Mode | null>(null);
  const localSubmission = useSubmission();
  const submission = sharedSubmission ?? localSubmission;
  const selectingMode = modes.length > 1;
  const busy = submission.pending !== null;
  const otherMode = sentMode !== null && mode !== sentMode;
  const modeGroup = useId();
  const heading = useHeadingFocus(`${step.kind}:${String(visible)}`);

  useEffect(() => {
    if (resendAt === 0) return;
    const timer = window.setInterval(() => {
      const seconds = Math.max(0, Math.ceil((resendAt - performance.now()) / 1000));
      setRemaining(seconds);
      if (seconds === 0) window.clearInterval(timer);
    }, 1000);
    return () => {
      window.clearInterval(timer);
    };
  }, [resendAt]);

  function send(label: "send" | "resend") {
    if (otherMode || performance.now() < resendAt) return;
    const address = email.trim();
    setFieldError(undefined);
    submission.clearError();
    if (!validEmail(address)) {
      setFieldError("invalidEmail");
      return;
    }
    submission.submit(
      label,
      async () => {
        const challenge = await createChallenge(address, mode, locale);
        if (!isUuid(challenge.challenge_id) || !isTimestamp(challenge.expires_at)) {
          throw new Error("Invalid email challenge response");
        }
        setEmail(address);
        setSentMode(mode);
        setCode("");
        setResendAt(performance.now() + resendDelay);
        setRemaining(resendDelay / 1000);
        setStep({ kind: mode === "otp" ? "email-otp" : "email-magic-sent", challenge });
      },
      (cause) =>
        hasHttpStatus(cause, 409)
          ? "emailConflict"
          : purpose === "identity"
            ? identityErrorKey(cause, "sendEmailError")
            : runtimeErrorKey(cause, "sendEmailError"),
    );
  }

  function verify() {
    if (step.kind !== "email-otp") return;
    submission.clearError();
    if (!/^\d{6}$/u.test(code.trim())) {
      setFieldError("invalidCode");
      return;
    }
    setFieldError(undefined);
    submission.submit(
      "verify",
      () => verifyCode(step.challenge.challenge_id, code.trim()),
      (cause) =>
        hasHttpStatus(cause, 401, 404, 410)
          ? "codeExpired"
          : runtimeErrorKey(cause, "verifyCodeError"),
    );
  }

  const error =
    submission.error === null ? null : <InlineAlert tone="danger">{submission.error}</InlineAlert>;
  const wait = remaining > 0 ? t("resendWait", { seconds: remaining }) : "";

  if (step.kind === "email-entry") {
    return (
      <div className="grid gap-4">
        {sentMode === null && entryBefore}
        {onBack !== undefined && (
          <Button
            className="-ms-2.5 justify-self-start text-owl-muted hover:text-owl-ink"
            variant="quiet"
            size="sm"
            disabled={busy}
            onClick={onBack}
          >
            <ArrowLeft size={14} aria-hidden="true" className="rtl:-scale-x-100" /> {t("back")}
          </Button>
        )}
        <div>
          {onBack !== undefined && (
            <h2 ref={heading} tabIndex={-1} className="text-base font-semibold">
              {purpose === "login" ? t("continueEmail") : t("verifyEmail")}
            </h2>
          )}
          <p className="mt-1 text-sm leading-relaxed text-owl-muted">
            {mode === "otp" ? t("enterEmailForCode") : t("enterEmailForLink")}
          </p>
        </div>
        <form
          className="grid gap-4"
          noValidate
          onSubmit={(event) => {
            event.preventDefault();
            send("send");
          }}
        >
          <Field
            label={
              lastUsedBadge ? (
                <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-1">
                  {t("emailAddress")} <LastUsedBadge>{lastUsedBadge}</LastUsedBadge>
                </span>
              ) : (
                t("emailAddress")
              )
            }
            {...(fieldError ? { error: t(fieldError) } : {})}
          >
            {(props) => (
              <Input
                {...props}
                type="email"
                dir="ltr"
                name="email"
                placeholder="name@example.com"
                autoComplete="email"
                required
                maxLength={254}
                disabled={busy}
                value={email}
                onChange={(event) => {
                  setEmail(event.currentTarget.value);
                  setFieldError(undefined);
                  submission.clearError();
                }}
              />
            )}
          </Field>
          {selectingMode && (
            <fieldset disabled={busy} className="grid min-w-0 gap-2">
              <legend className="mb-2 text-sm font-semibold">{t("chooseProof")}</legend>
              <div className="grid grid-cols-2 rounded-md border border-owl-border bg-owl-sidebar p-1">
                {modes.includes("otp") && (
                  <label className="relative cursor-pointer">
                    <input
                      type="radio"
                      name={modeGroup}
                      className="peer sr-only"
                      checked={mode === "otp"}
                      onChange={() => {
                        setMode("otp");
                      }}
                    />
                    <span className="block rounded-sm px-2 py-1.5 text-center text-sm text-owl-muted transition-colors peer-checked:bg-owl-surface peer-checked:font-semibold peer-checked:text-owl-ink peer-checked:shadow-[0_1px_2px_rgb(19_32_28/0.08)] peer-focus-visible:outline-2 peer-focus-visible:outline-owl-accent forced-colors:peer-checked:outline">
                      {t("verificationCode")}
                    </span>
                  </label>
                )}
                {modes.includes("magic_link") && (
                  <label className="relative cursor-pointer">
                    <input
                      type="radio"
                      name={modeGroup}
                      className="peer sr-only"
                      checked={mode === "magic_link"}
                      onChange={() => {
                        setMode("magic_link");
                      }}
                    />
                    <span className="block rounded-sm px-2 py-1.5 text-center text-sm text-owl-muted transition-colors peer-checked:bg-owl-surface peer-checked:font-semibold peer-checked:text-owl-ink peer-checked:shadow-[0_1px_2px_rgb(19_32_28/0.08)] peer-focus-visible:outline-2 peer-focus-visible:outline-owl-accent forced-colors:peer-checked:outline">
                      {purpose === "login" ? t("signInLink") : t("verificationLink")}
                    </span>
                  </label>
                )}
              </div>
            </fieldset>
          )}
          {(otherMode || (sentMode !== null && purpose === "login" && entryBefore != null)) && (
            <InlineAlert>
              {t(purpose === "login" ? "emailMethodFixedLogin" : "emailMethodFixedMutation")}
            </InlineAlert>
          )}
          {error}
          <Button
            variant="primary"
            type="submit"
            fullWidth
            busy={busy}
            disabled={remaining > 0 || otherMode}
          >
            {mode === "otp"
              ? t("sendVerificationCode")
              : purpose === "login"
                ? t("sendSignInLink")
                : t("sendVerificationLink")}
            {wait}
          </Button>
        </form>
      </div>
    );
  }

  const [emailBefore, emailAfter] = splitMessage(
    t(step.kind === "email-otp" ? "checkEmailForCode" : "checkEmailForLink"),
    "email",
  );
  const [expiryBefore, expiryAfter] = splitMessage(t("expiresAt"), "time");
  return (
    <div className="grid gap-4">
      <div>
        {step.kind === "email-magic-sent" && (
          <Mail size={20} aria-hidden="true" className="mb-2 text-owl-accent" />
        )}
        <h2 ref={heading} tabIndex={-1} className="text-base font-semibold">
          {step.kind === "email-otp" ? t("enterCode") : t("checkEmail")}
        </h2>
        <p className="mt-1 text-sm leading-relaxed wrap-anywhere text-owl-muted">
          {emailBefore}
          <strong className="font-semibold text-owl-ink">
            <bdi dir="ltr">{email}</bdi>
          </strong>
          {emailAfter}
        </p>
        <p className="mt-1 text-xs text-owl-muted">
          {expiryBefore}
          <Timestamp value={step.challenge.expires_at} />
          {expiryAfter}
        </p>
      </div>
      {step.kind === "email-otp" && (
        <form
          className="grid gap-4"
          noValidate
          onSubmit={(event) => {
            event.preventDefault();
            verify();
          }}
        >
          <Field label={t("verificationCode")} {...(fieldError ? { error: t(fieldError) } : {})}>
            {(props) => (
              <Input
                {...props}
                type="text"
                name="code"
                dir="ltr"
                placeholder="123456"
                maxLength={6}
                inputMode="numeric"
                autoComplete="one-time-code"
                required
                className="min-h-12 text-center font-mono text-lg tracking-[0.3em]"
                disabled={busy}
                value={code}
                onPaste={(event) => {
                  // Plain Arabic mail isolates the code; remove the pair before maxLength applies.
                  const isolated = /^\u2066([0-9]{6})\u2069$/u.exec(
                    event.clipboardData.getData("text/plain").trim(),
                  );
                  const digits = isolated?.[1];
                  if (digits === undefined) return;
                  event.preventDefault();
                  setCode(digits);
                  setFieldError(undefined);
                  submission.clearError();
                }}
                onChange={(event) => {
                  setCode(event.currentTarget.value);
                  setFieldError(undefined);
                  submission.clearError();
                }}
              />
            )}
          </Field>
          {error}
          <Button
            variant="primary"
            type="submit"
            fullWidth
            busy={submission.pending === "verify"}
            disabled={busy}
          >
            {t("verifyCode")}
          </Button>
        </form>
      )}
      {step.kind === "email-magic-sent" && error}
      <div className="flex flex-wrap gap-1.5">
        <Button
          variant="quiet"
          size="sm"
          busy={submission.pending === "resend"}
          disabled={busy || remaining > 0}
          onClick={() => {
            send("resend");
          }}
        >
          {step.kind === "email-otp" ? t("resendCode") : t("resendLink")}
          {wait}
        </Button>
        <Button
          variant="quiet"
          size="sm"
          disabled={busy}
          onClick={() => {
            setEmail("");
            setCode("");
            setFieldError(undefined);
            submission.clearError();
            setStep({ kind: "email-entry" });
          }}
        >
          {t("changeEmail")}
        </Button>
        {step.kind === "email-magic-sent" && modes.includes("otp") && (
          <Button
            variant="quiet"
            size="sm"
            disabled={busy}
            onClick={() => {
              setMode("otp");
              setFieldError(undefined);
              submission.clearError();
              setStep({ kind: "email-entry" });
            }}
          >
            {t("switchToCode")}
          </Button>
        )}
      </div>
    </div>
  );
}
