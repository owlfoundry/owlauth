import { useNameIsolation, useRuntimeT } from "../i18n";
import { useEffect, useRef, useState } from "react";

import { providerBrandIcon } from "../../shared/brand/ProviderIcon";
import { Button, InlineAlert } from "../../shared/ui";
import type { InteractionBootstrap } from "../bootstrap";
import { checkedReply, navigateToReply, runtimeClient } from "../client";
import { EmailProof } from "../components/EmailProof";
import { HostedShell } from "../components/HostedShell";
import { MethodButton } from "../components/MethodButton";
import { TerminalView } from "../components/TerminalView";
import { useSubmission } from "../submission";

export function LoginFlow({ data }: { readonly data: InteractionBootstrap }) {
  const t = useRuntimeT();
  const isolate = useNameIsolation();
  const {
    project_name,
    application_name,
    csrf,
    project_public_id,
    interaction_id,
    providers,
    email_proof_modes,
    session_reuse_available,
    last_used_method,
  } = data;
  const emailHint = last_used_method?.kind === "email" ? last_used_method : undefined;
  const [leaving, setLeaving] = useState(false);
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
        tone={expired ? "danger" : "neutral"}
        title={expired ? t("signInExpired") : t("signInEnded")}
        message={t("signInRecovery")}
      />
    );
  }
  if (data.selected_provider_key) return <ProviderContinuation data={data} />;
  if (leaving) {
    return (
      <TerminalView
        projectName={project_name}
        title={t("continuingSignIn")}
        message={t("continuingHelp")}
      />
    );
  }
  if (!hasMethods && !session_reuse_available) {
    return (
      <TerminalView
        projectName={project_name}
        tone="danger"
        title={t("noSignInMethods")}
        message={t("noSignInMethodsHelp")}
      />
    );
  }

  const methods = (
    <>
      {session_reuse_available && (
        <div className="grid gap-2 rounded-lg border border-owl-accent-border bg-owl-accent-soft p-3">
          <p className="text-sm font-semibold text-owl-accent">{t("quickContinue")}</p>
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
                  setLeaving(true);
                },
                "reuseSessionError",
              );
            }}
          >
            {t("reuseSession")}
          </Button>
        </div>
      )}
      {providers.map((provider) => (
        <MethodButton
          key={provider.key}
          provider={providerBrandIcon(provider.kind, provider.brand)}
          badge={
            last_used_method?.kind === "provider" && last_used_method.provider_key === provider.key
              ? t("lastUsed")
              : undefined
          }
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
                setLeaving(true);
              },
              "signInProviderError",
            );
          }}
        >
          {t("continueWithProvider", { provider: isolate(provider.display_name) })}
        </MethodButton>
      ))}
      {providers.length > 0 && hasEmail && (
        <div className="flex items-center gap-3 py-1 text-xs text-owl-muted">
          <span aria-hidden="true" className="h-px flex-1 bg-owl-border" />
          {t("or")}
          <span aria-hidden="true" className="h-px flex-1 bg-owl-border" />
        </div>
      )}
    </>
  );
  return (
    <HostedShell
      projectName={project_name}
      title={t("signInTo", { application: isolate(application_name) })}
      subtitle={t("chooseSignIn")}
    >
      {hasEmail ? (
        <EmailProof
          modes={email_proof_modes}
          lastUsedBadge={emailHint ? t("lastUsed") : undefined}
          defaultMode={emailHint?.email_mode ?? undefined}
          purpose="login"
          sharedSubmission={submission}
          entryBefore={methods}
          createChallenge={async (email, method, lang) =>
            checkedReply(
              await runtimeClient().POST(
                "/v1/projects/{project_public_id}/auth/interactions/{interaction}/email/challenges",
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
                "/v1/projects/{project_public_id}/auth/interactions/{interaction}/email/otp/verify",
                {
                  params,
                  body: { csrf, challenge_id, code },
                },
              ),
            );
            navigateToReply(reply, true);
            setLeaving(true);
          }}
        />
      ) : (
        <div className="grid gap-3">
          {methods}
          {submission.error !== null && <InlineAlert tone="danger">{submission.error}</InlineAlert>}
        </div>
      )}
    </HostedShell>
  );
}

function ProviderContinuation({ data }: { readonly data: InteractionBootstrap }) {
  const t = useRuntimeT();
  const isolate = useNameIsolation();
  const selected = data.providers.find((provider) => provider.key === data.selected_provider_key);
  const [failed, setFailed] = useState(false);
  const attempted = useRef(false);
  useEffect(() => {
    if (attempted.current || !selected) return;
    attempted.current = true;
    void (async () => {
      try {
        const reply = checkedReply(
          await runtimeClient().POST(
            "/v1/projects/{project_public_id}/auth/interactions/{interaction}/provider",
            {
              params: {
                path: {
                  project_public_id: data.project_public_id,
                  interaction: data.interaction_id,
                },
              },
              body: { csrf: data.csrf, provider_key: selected.key },
            },
          ),
        );
        navigateToReply(reply);
      } catch {
        setFailed(true);
      }
    })();
  }, [data, selected]);

  if (!selected || failed) {
    return (
      <TerminalView
        projectName={data.project_name}
        tone="danger"
        title={
          selected
            ? t("providerContinuationFailed", { provider: isolate(selected.display_name) })
            : t("providerUnavailable")
        }
        message={t("providerRestart")}
      />
    );
  }
  return (
    <TerminalView
      projectName={data.project_name}
      title={t("providerContinuing", { provider: isolate(selected.display_name) })}
      message={t("continuingHelp")}
    />
  );
}
