import { useSharedT } from "../../shared/i18n";
import type { RuntimeMessageKey } from "../i18n";
import { useNameIsolation, useRuntimeT } from "../i18n";
import { useId, useState } from "react";

import type { components } from "../../generated/runtime-openapi";
import { Button, InlineAlert, StatusBadge } from "../../shared/ui";
import { isSlot } from "../bootstrap";
import type { MutationBootstrap } from "../bootstrap";
import { checkedReply, navigateToReply, runtimeClient } from "../client";
import { EmailProof } from "../components/EmailProof";
import { HostedShell } from "../components/HostedShell";
import { providerBrandIcon } from "../../shared/brand/ProviderIcon";
import { MethodButton } from "../components/MethodButton";
import { TerminalView } from "../components/TerminalView";
import { identityErrorKey } from "../errors";
import { useSubmission } from "../submission";

type Slot = components["schemas"]["MutationSlot"];
const titles: Record<MutationBootstrap["kind"], RuntimeMessageKey> = {
  link: "linkIdentity",
  unlink: "unlinkIdentity",
  merge: "mergeAccounts",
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
  const t = useRuntimeT();
  const isolate = useNameIsolation();
  const shared = useSharedT();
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
          <p className="font-mono text-xs text-owl-muted">{t("proofNumber", { number })}</p>
          <h2 id={headingId} className="mt-0.5 text-sm font-semibold">
            {data.kind === "merge" && number === 2
              ? t("secondExistingAccount")
              : slot.purpose === "existing_identity"
                ? t("existingIdentity")
                : t("newIdentity")}
          </h2>
        </div>
        {slot.verified ? (
          <StatusBadge label={shared("verified")} tone="success" />
        ) : (
          <StatusBadge label={shared("pending")} />
        )}
      </div>
      {!slot.verified && (
        <div className="mt-3 grid gap-2.5">
          {email_proof_modes.length > 0 && (
            <div hidden={!emailSelected}>
              <EmailProof
                modes={email_proof_modes}
                purpose="identity"
                visible={emailSelected}
                sharedSubmission={submission}
                onBack={() => {
                  setEmailSelected(false);
                }}
                createChallenge={async (email, method, lang) =>
                  checkedReply(
                    await runtimeClient().POST(
                      "/v1/projects/{project_public_id}/auth/identity-mutations/{intent}/slots/{slot}/email/challenges",
                      {
                        params,
                        body: { csrf, email, method, lang },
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
            </div>
          )}
          {!emailSelected && (
            <>
              {submission.error !== null && (
                <InlineAlert tone="danger">{submission.error}</InlineAlert>
              )}
              {providers.map((provider) => (
                <MethodButton
                  key={provider.key}
                  provider={providerBrandIcon(provider.kind, provider.brand)}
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
                      (error) => identityErrorKey(error, "verificationProviderError"),
                    );
                  }}
                >
                  {t("verifyWithProvider", { provider: isolate(provider.display_name) })}
                </MethodButton>
              ))}
              {email_proof_modes.length > 0 && (
                <MethodButton
                  provider="email"
                  disabled={busy}
                  onClick={() => {
                    submission.clearError();
                    setEmailSelected(true);
                  }}
                >
                  {t("verifyEmail")}
                </MethodButton>
              )}
              {email_proof_modes.length === 0 && providers.length === 0 && (
                <InlineAlert tone="warning">{t("noVerificationMethods")}</InlineAlert>
              )}
            </>
          )}
        </div>
      )}
    </section>
  );
}

export function IdentityMutationFlow({ data }: { readonly data: MutationBootstrap }) {
  const t = useRuntimeT();
  const { csrf, project_name, project_public_id, intent_id } = data;
  const [slots, setSlots] = useState(data.slots);
  const [state, setState] = useState<MutationBootstrap["status"] | "ready">(data.status);
  const submission = useSubmission();

  if (state === "ready") {
    return (
      <TerminalView
        wide
        projectName={project_name}
        tone="success"
        title={t("verificationComplete")}
        message={t("verificationCompleteHelp")}
      />
    );
  }
  if (state !== "pending") {
    return (
      <TerminalView
        wide
        projectName={project_name}
        tone={state === "confirmed" ? "success" : "neutral"}
        title={state === "cancelled" ? t("identityCancelled") : t("identityFinalized")}
        message={t("identityRecovery")}
      />
    );
  }

  const allVerified = slots.length > 0 && slots.every((slot) => slot.verified);
  return (
    <HostedShell
      wide
      projectName={project_name}
      title={t(titles[data.kind])}
      subtitle={t("identityVerificationHelp")}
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
        {!allVerified && <p className="text-sm text-owl-muted">{t("proofsRequired")}</p>}
        <Button
          variant="primary"
          fullWidth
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
              (error) => identityErrorKey(error, "confirmProofError"),
            );
          }}
        >
          {t("confirmProof")}
        </Button>
      </div>
    </HostedShell>
  );
}
