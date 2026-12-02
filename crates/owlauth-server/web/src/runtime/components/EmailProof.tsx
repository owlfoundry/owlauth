import { ArrowLeft, Mail } from "lucide-react";
import { useEffect, useId, useState } from "react";

import type { components } from "../../generated/runtime-openapi";
import { Button, Field, InlineAlert, Input, Timestamp } from "../../shared/ui";
import { isTimestamp, isUuid } from "../bootstrap";
import { hasHttpStatus, requestMessage } from "../client";
import { useSubmission } from "../submission";
import { useHeadingFocus } from "./HostedShell";

type Mode = components["schemas"]["EmailProofMode"];
type Challenge = components["schemas"]["EmailChallengeResponse"];
type EmailStep =
  { kind: "email-entry" } | { kind: "email-otp" | "email-magic-sent"; challenge: Challenge };

interface EmailProofProps {
  readonly modes: readonly Mode[];
  readonly purpose: "login" | "identity";
  readonly onBack: () => void;
  readonly createChallenge: (email: string, method: Mode) => Promise<Challenge>;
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
  purpose,
  onBack,
  createChallenge,
  verifyCode,
}: EmailProofProps) {
  const [step, setStep] = useState<EmailStep>({ kind: "email-entry" });
  const [mode, setMode] = useState<Mode>(modes.includes("otp") ? "otp" : "magic_link");
  const [email, setEmail] = useState("");
  const [code, setCode] = useState("");
  const [fieldError, setFieldError] = useState<string | undefined>();
  const [resendAt, setResendAt] = useState(0);
  const [remaining, setRemaining] = useState(0);
  const [showSwitchGuidance, setShowSwitchGuidance] = useState(false);
  const submission = useSubmission();
  const selectingMode = resendAt === 0 && modes.length > 1;
  const busy = submission.pending !== null;
  const modeGroup = useId();
  const heading = useHeadingFocus(step.kind);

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
    if (performance.now() < resendAt) return;
    const address = email.trim();
    setFieldError(undefined);
    submission.clearError();
    if (!validEmail(address)) {
      setFieldError("Enter a valid email address.");
      return;
    }
    submission.submit(
      label,
      async () => {
        const challenge = await createChallenge(address, mode);
        if (!isUuid(challenge.challenge_id) || !isTimestamp(challenge.expires_at)) {
          throw new Error("Invalid email challenge response");
        }
        setEmail(address);
        setCode("");
        setResendAt(performance.now() + resendDelay);
        setRemaining(resendDelay / 1000);
        setStep({ kind: mode === "otp" ? "email-otp" : "email-magic-sent", challenge });
      },
      (cause) =>
        hasHttpStatus(cause, 409)
          ? "A new email can’t be sent yet. Try again later, or start a new request."
          : requestMessage(cause, "We couldn’t send the email. Try again."),
    );
  }

  function verify() {
    if (step.kind !== "email-otp") return;
    submission.clearError();
    if (!/^\d{6}$/u.test(code.trim())) {
      setFieldError("Enter the six-digit verification code.");
      return;
    }
    setFieldError(undefined);
    submission.submit(
      "verify",
      () => verifyCode(step.challenge.challenge_id, code.trim()),
      (cause) =>
        hasHttpStatus(cause, 401, 404, 410)
          ? "That code is invalid or expired. Check it or send a new code."
          : requestMessage(cause, "We couldn’t verify the code. Try again."),
    );
  }

  const error =
    submission.error === null ? null : <InlineAlert tone="danger">{submission.error}</InlineAlert>;
  const wait = remaining > 0 ? ` in ${String(remaining)}s` : "";

  if (step.kind === "email-entry") {
    return (
      <div className="grid gap-4">
        {resendAt === 0 && (
          <Button
            className="-ml-2.5 justify-self-start text-owl-muted hover:text-owl-ink"
            variant="quiet"
            size="sm"
            disabled={busy}
            onClick={onBack}
          >
            <ArrowLeft size={14} aria-hidden="true" /> Back
          </Button>
        )}
        <div>
          <h2 ref={heading} tabIndex={-1} className="text-base font-semibold">
            {purpose === "login" ? "Continue with email" : "Verify by email"}
          </h2>
          <p className="mt-1 text-sm leading-relaxed text-owl-muted">
            {mode === "otp"
              ? "Enter your email address to receive a one-time verification code."
              : "Enter your email address and we’ll send you a link to continue."}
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
          <Field label="Email address" {...(fieldError ? { error: fieldError } : {})}>
            {(props) => (
              <Input
                {...props}
                type="email"
                name="email"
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
              <legend className="mb-2 text-sm font-semibold">
                How should we verify your email?
              </legend>
              <div className="grid grid-cols-2 rounded-md border border-owl-border-strong p-1">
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
                    <span className="block rounded-sm px-2 py-2 text-center text-sm peer-checked:bg-owl-accent-soft peer-checked:font-semibold peer-focus-visible:outline-2 peer-focus-visible:outline-owl-accent forced-colors:peer-checked:outline">
                      Verification code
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
                    <span className="block rounded-sm px-2 py-2 text-center text-sm peer-checked:bg-owl-accent-soft peer-checked:font-semibold peer-focus-visible:outline-2 peer-focus-visible:outline-owl-accent forced-colors:peer-checked:outline">
                      {purpose === "login" ? "Sign-in link" : "Verification link"}
                    </span>
                  </label>
                )}
              </div>
            </fieldset>
          )}
          {error}
          <Button variant="primary" type="submit" fullWidth busy={busy} disabled={remaining > 0}>
            {mode === "otp"
              ? "Send verification code"
              : purpose === "login"
                ? "Send sign-in link"
                : "Send verification link"}
            {wait}
          </Button>
        </form>
      </div>
    );
  }

  return (
    <div className="grid gap-4">
      <div>
        {step.kind === "email-magic-sent" && (
          <Mail size={20} aria-hidden="true" className="mb-2 text-owl-accent" />
        )}
        <h2 ref={heading} tabIndex={-1} className="text-base font-semibold">
          {step.kind === "email-otp" ? "Enter your verification code" : "Check your email"}
        </h2>
        <p className="mt-1 text-sm leading-relaxed wrap-anywhere text-owl-muted">
          Check <strong className="font-semibold text-owl-ink">{email}</strong> for{" "}
          {step.kind === "email-otp" ? "a one-time code" : "a link to continue"}.
        </p>
        <p className="mt-1 text-xs text-owl-muted">
          Expires <Timestamp value={step.challenge.expires_at} />.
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
          <Field label="Verification code" {...(fieldError ? { error: fieldError } : {})}>
            {(props) => (
              <Input
                {...props}
                type="text"
                name="code"
                inputMode="numeric"
                autoComplete="one-time-code"
                required
                className="min-h-12 text-center font-mono text-lg tracking-[0.3em]"
                disabled={busy}
                value={code}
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
            Verify code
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
          {step.kind === "email-otp" ? "Send a new code" : "Send a new link"}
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
          Use a different email
        </Button>
        {step.kind === "email-magic-sent" && modes.includes("otp") && (
          <Button
            variant="quiet"
            size="sm"
            disabled={busy}
            onClick={() => {
              setShowSwitchGuidance(true);
            }}
          >
            Use a verification code instead
          </Button>
        )}
      </div>
      {step.kind === "email-magic-sent" && showSwitchGuidance && (
        <InlineAlert>
          This request uses an email link.{" "}
          {purpose === "login"
            ? "Return to the app and start a new sign-in"
            : "Ask the person who sent this request for a new verification request"}{" "}
          to choose a code.
        </InlineAlert>
      )}
    </div>
  );
}
