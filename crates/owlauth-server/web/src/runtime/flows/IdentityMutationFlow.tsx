import { useId, useState } from "react";

import type { components } from "../../generated/runtime-openapi";
import { Button, InlineAlert, StatusBadge } from "../../shared/ui";
import { isSlot } from "../bootstrap";
import type { MutationBootstrap } from "../bootstrap";
import { checkedReply, navigateToReply, runtimeClient } from "../client";
import { EmailProof } from "../components/EmailProof";
import { HostedShell } from "../components/HostedShell";
import { MethodButton } from "../components/MethodButton";
import { TerminalView } from "../components/TerminalView";
import { useSubmission } from "../submission";

type Slot = components["schemas"]["MutationSlot"];
const titles: Record<MutationBootstrap["kind"], string> = {
  link: "Link identity",
  unlink: "Unlink identity",
  merge: "Merge accounts",
};

function ProofSlot({
  data,
  slot,
  number,
  onVerified,
}: {
  readonly data: MutationBootstrap;
  readonly slot: Slot;
  readonly number: number;
  readonly onVerified: (id: string) => void;
}) {
  const { csrf, project_public_id, intent_id, providers, email_proof_modes } = data;
  const [emailSelected, setEmailSelected] = useState(false);
  const [redirecting, setRedirecting] = useState(false);
  const submission = useSubmission();
  const busy = submission.pending !== null || redirecting;
  const params = { path: { project_public_id, intent: intent_id, slot: slot.id } };
  const headingId = useId();

  return (
    <section
      aria-labelledby={headingId}
      className="min-w-0 rounded-md border border-owl-border bg-owl-surface-subtle p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <p className="font-mono text-xs text-owl-muted">Proof {number}</p>
          <h2 id={headingId} className="mt-0.5 text-sm font-semibold">
            {slot.purpose === "existing_identity" ? "Existing identity" : "New identity"}
          </h2>
        </div>
        {slot.verified ? (
          <StatusBadge label="Verified" tone="success" />
        ) : (
          <StatusBadge label="Pending" />
        )}
      </div>
      {!slot.verified && (
        <div className="mt-3 grid gap-2.5">
          {emailSelected ? (
            <EmailProof
              modes={email_proof_modes}
              purpose="identity"
              onBack={() => {
                setEmailSelected(false);
              }}
              createChallenge={async (email, method) =>
                checkedReply(
                  await runtimeClient().POST(
                    "/v1/projects/{project_public_id}/auth/identity-mutations/{intent}/slots/{slot}/email/challenges",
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
                    "/v1/projects/{project_public_id}/auth/identity-mutations/{intent}/slots/{slot}/email/otp/verify",
                    {
                      params,
                      body: { csrf, challenge_id, code },
                    },
                  ),
                );
                if (
                  !isSlot(reply.slot) ||
                  reply.slot.id !== slot.id ||
                  reply.slot.purpose !== slot.purpose ||
                  !reply.slot.verified
                ) {
                  throw new Error("Proof slot was not verified");
                }
                onVerified(slot.id);
              }}
            />
          ) : (
            <>
              {submission.error !== null && (
                <InlineAlert tone="danger">{submission.error}</InlineAlert>
              )}
              {email_proof_modes.length > 0 && (
                <MethodButton
                  provider="email"
                  disabled={busy}
                  onClick={() => {
                    submission.clearError();
                    setEmailSelected(true);
                  }}
                >
                  Verify by email
                </MethodButton>
              )}
              {providers.map((provider) => (
                <MethodButton
                  key={provider.key}
                  provider={provider.kind}
                  disabled={busy}
                  busy={submission.pending === provider.key}
                  onClick={() => {
                    submission.submit(
                      provider.key,
                      async () => {
                        const reply = checkedReply(
                          await runtimeClient().POST(
                            "/v1/projects/{project_public_id}/auth/identity-mutations/{intent}/slots/{slot}/provider",
                            {
                              params,
                              body: { csrf, provider_key: provider.key },
                            },
                          ),
                        );
                        navigateToReply(reply);
                        setRedirecting(true);
                      },
                      "We couldn’t open this verification provider. Try again or choose another method.",
                    );
                  }}
                >
                  Verify with {provider.display_name}
                </MethodButton>
              ))}
              {email_proof_modes.length === 0 && providers.length === 0 && (
                <InlineAlert tone="warning">
                  No verification methods are available. Ask the person who sent this request for
                  help.
                </InlineAlert>
              )}
            </>
          )}
        </div>
      )}
    </section>
  );
}

export function IdentityMutationFlow({ data }: { readonly data: MutationBootstrap }) {
  const { csrf, project_name, project_public_id, intent_id } = data;
  const [slots, setSlots] = useState(data.slots);
  const [state, setState] = useState<MutationBootstrap["status"] | "ready">(data.status);
  const submission = useSubmission();

  if (state === "ready") {
    return (
      <TerminalView
        wide
        projectName={project_name}
        title="Verification complete"
        message="The operator can now finalize this change in the Control Console. Identity ownership hasn’t changed yet."
      />
    );
  }
  if (state !== "pending") {
    return (
      <TerminalView
        wide
        projectName={project_name}
        title={
          state === "cancelled"
            ? "Identity request cancelled"
            : "Identity request already finalized"
        }
        message="Ask the person who sent the request for a new link if you still need to verify your identity."
      />
    );
  }

  const allVerified = slots.length > 0 && slots.every((slot) => slot.verified);
  return (
    <HostedShell
      wide
      projectName={project_name}
      title={titles[data.kind]}
      subtitle="Verify the identities below so the operator can finalize this change."
    >
      <div className="grid gap-4">
        {slots.map((slot, index) => (
          <ProofSlot
            key={slot.id}
            number={index + 1}
            data={data}
            slot={slot}
            onVerified={(id) => {
              setSlots((current) =>
                current.map((entry) => (entry.id === id ? { ...entry, verified: true } : entry)),
              );
            }}
          />
        ))}
        {submission.error !== null && <InlineAlert tone="danger">{submission.error}</InlineAlert>}
        <Button
          variant="primary"
          className="justify-self-end"
          busy={submission.pending !== null}
          disabled={!allVerified}
          onClick={() => {
            if (!allVerified) return;
            submission.submit(
              "confirm",
              async () => {
                const reply = checkedReply(
                  await runtimeClient().POST(
                    "/v1/projects/{project_public_id}/auth/identity-mutations/{intent}/confirm",
                    {
                      params: { path: { project_public_id, intent: intent_id } },
                      body: { csrf },
                    },
                  ),
                );
                // Runtime records readiness; the intent stays pending until Control applies it.
                if (reply.status !== "pending" || reply.intent_id !== intent_id)
                  throw new Error("Proof is not ready");
                setState("ready");
              },
              "We couldn’t confirm these proofs. Try again or ask the person who sent the request for help.",
            );
          }}
        >
          Confirm proof ready
        </Button>
      </div>
    </HostedShell>
  );
}
