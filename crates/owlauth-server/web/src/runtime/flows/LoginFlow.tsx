import { useLayoutEffect, useRef, useState } from "react";

import { Button, InlineAlert } from "../../shared/ui";
import type { InteractionBootstrap } from "../bootstrap";
import { checkedReply, navigateToReply, runtimeClient } from "../client";
import { EmailProof } from "../components/EmailProof";
import { HostedShell } from "../components/HostedShell";
import { MethodButton } from "../components/MethodButton";
import { TerminalView } from "../components/TerminalView";
import { useSubmission } from "../submission";

export function LoginFlow({ data }: { readonly data: InteractionBootstrap }) {
  const {
    project_name,
    application_name,
    csrf,
    project_public_id,
    interaction_id,
    providers,
    email_proof_modes,
    session_reuse_available,
  } = data;
  const [step, setStep] = useState<"methods" | "email" | "leaving">("methods");
  const emailButton = useRef<HTMLButtonElement>(null);
  const returningToMethods = useRef(false);
  useLayoutEffect(() => {
    if (step === "methods" && returningToMethods.current) {
      returningToMethods.current = false;
      emailButton.current?.focus();
    }
  }, [step]);
  const [expired] = useState(() => Date.parse(data.expires_at) <= Date.now());
  const submission = useSubmission();
  const params = { path: { project_public_id, interaction: interaction_id } };
  const busy = submission.pending !== null;
  const hasEmail = email_proof_modes.length > 0;
  const hasMethods = hasEmail || providers.length > 0;

  if (expired || data.status !== "started") {
    return (
      <TerminalView
        projectName={project_name}
        title={expired ? "Sign-in request expired" : "This sign-in request has ended"}
        message="Return to the app and start a new sign-in if you still need access."
      />
    );
  }
  if (step === "leaving") {
    return (
      <TerminalView
        projectName={project_name}
        title="Continuing sign-in"
        message="If you aren’t redirected, return to the app and start a new sign-in."
      />
    );
  }
  if (!hasMethods && !session_reuse_available) {
    return (
      <TerminalView
        projectName={project_name}
        title="No sign-in methods available"
        message="Return to the app or ask the project operator for help signing in."
      />
    );
  }

  return (
    <HostedShell
      projectName={project_name}
      title={`Sign in to ${application_name}`}
      subtitle={step === "methods" ? "Choose how you’d like to continue." : ""}
    >
      {step === "methods" ? (
        <div className="grid gap-3">
          {submission.error !== null && <InlineAlert tone="danger">{submission.error}</InlineAlert>}
          {hasEmail && (
            <MethodButton
              provider="email"
              ref={emailButton}
              disabled={busy}
              onClick={() => {
                submission.clearError();
                setStep("email");
              }}
            >
              Continue with email
            </MethodButton>
          )}
          {providers.map((provider) => (
            <MethodButton
              key={provider.key}
              provider={provider.kind}
              disabled={busy}
              busy={submission.pending === `provider:${provider.key}`}
              onClick={() => {
                submission.submit(
                  `provider:${provider.key}`,
                  async () => {
                    const reply = checkedReply(
                      await runtimeClient().POST(
                        "/v1/projects/{project_public_id}/auth/interactions/{interaction}/provider",
                        {
                          params,
                          body: { csrf, provider_key: provider.key },
                        },
                      ),
                    );
                    navigateToReply(reply);
                    setStep("leaving");
                  },
                  "We couldn’t open this sign-in provider. Try again or choose another method.",
                );
              }}
            >
              Continue with {provider.display_name}
            </MethodButton>
          ))}
          {session_reuse_available && (
            <>
              {hasMethods && (
                <div className="flex items-center gap-3 py-1 text-xs text-owl-muted">
                  <span aria-hidden="true" className="h-px flex-1 bg-owl-border" />
                  or
                  <span aria-hidden="true" className="h-px flex-1 bg-owl-border" />
                </div>
              )}
              <Button
                variant="secondary"
                fullWidth
                disabled={busy}
                busy={submission.pending === "reuse"}
                className="min-h-11 whitespace-normal"
                onClick={() => {
                  submission.submit(
                    "reuse",
                    async () => {
                      const reply = checkedReply(
                        await runtimeClient().POST(
                          "/v1/projects/{project_public_id}/auth/interactions/{interaction}/session/reuse",
                          { params, body: { csrf } },
                        ),
                      );
                      navigateToReply(reply, true);
                      setStep("leaving");
                    },
                    "We couldn’t use your existing session. Try again or choose another method.",
                  );
                }}
              >
                Continue with your existing session
              </Button>
            </>
          )}
        </div>
      ) : (
        <EmailProof
          modes={email_proof_modes}
          purpose="login"
          onBack={() => {
            returningToMethods.current = true;
            setStep("methods");
          }}
          createChallenge={async (email, method) =>
            checkedReply(
              await runtimeClient().POST(
                "/v1/projects/{project_public_id}/auth/interactions/{interaction}/email/challenges",
                {
                  params,
                  body: { csrf, email, method },
                },
              ),
            )
          }
          verifyCode={async (challenge_id, code) => {
            const reply = checkedReply(
              await runtimeClient().POST(
                "/v1/projects/{project_public_id}/auth/interactions/{interaction}/email/otp/verify",
                {
                  params,
                  body: { csrf, challenge_id, code },
                },
              ),
            );
            navigateToReply(reply, true);
            setStep("leaving");
          }}
        />
      )}
    </HostedShell>
  );
}
