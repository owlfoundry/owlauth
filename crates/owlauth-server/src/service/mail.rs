use std::time::{Duration, Instant};

use lettre::{Message, message::SinglePart};
use owlauth_key_provider::{
    ContextVersion, DeploymentId, FieldPurpose, MaterialId, MaterialKind, OpaqueEnvelope,
    OpenSecretRequest, OwnerId, OwnerKind, ProjectId, ProtectionContext, ProtectionContextParts,
    ProviderFormatVersion, ProviderId, RetryClassification, Scope, ValueError,
};
use serde::Deserialize;
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    ProviderRegistrations,
    crypto::VersionedKeyRing,
    db::outbox::{self, Claim, MailData, MailFinish},
    error::{AppError, ErrorKind},
    providers::{MailOutcome, MailTransport, SmtpTarget},
    telemetry::Metrics,
};

const MAX_ATTEMPTS: i32 = 5;

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct Payload {
    message_id: String,
    recipient: String,
    subject: String,
    text_body: String,
}

pub(crate) async fn deliver(
    pool: &PgPool,
    claim: &Claim,
    keys: &VersionedKeyRing,
    registrations: &ProviderRegistrations,
    deployment: &DeploymentId,
    transport: &dyn MailTransport,
    metrics: &Metrics,
) -> Result<(), AppError> {
    let start = Instant::now();
    let Some(data) = outbox::mail_data(pool, claim).await? else {
        return record_finish(pool, claim, MailFinish::Cancelled, metrics, start).await;
    };
    let finish = if claim.attempts > MAX_ATTEMPTS {
        MailFinish::Failed
    } else {
        match send(
            pool,
            claim,
            &data,
            keys,
            registrations,
            deployment,
            transport,
        )
        .await
        {
            Ok(Some(MailOutcome::Sent)) => MailFinish::Sent,
            Ok(Some(MailOutcome::Permanent)) => MailFinish::Failed,
            Ok(None) => MailFinish::Cancelled,
            Ok(Some(MailOutcome::PreDataTransient | MailOutcome::PostDataAmbiguous)) => {
                retry(claim, data.expires_at)
            }
            Err(error) => {
                error.log();
                if error.kind() == ErrorKind::Unavailable {
                    retry(claim, data.expires_at)
                } else {
                    MailFinish::Failed
                }
            }
        }
    };
    record_finish(pool, claim, finish, metrics, start).await
}

async fn record_finish(
    pool: &PgPool,
    claim: &Claim,
    finish: MailFinish,
    metrics: &Metrics,
    start: Instant,
) -> Result<(), AppError> {
    let status = outbox::finish_mail(pool, claim, finish).await?;
    let outcome = match status.as_deref() {
        Some("sent") => "delivered",
        Some("pending") => "retry",
        Some("failed") => "failed",
        Some("cancelled") => "cancelled",
        _ => return Ok(()), // A stale lease has no committed result to count.
    };
    metrics.delivery("mail", outcome, start);
    Ok(())
}

async fn send(
    pool: &PgPool,
    claim: &Claim,
    data: &MailData,
    keys: &VersionedKeyRing,
    registrations: &ProviderRegistrations,
    deployment: &DeploymentId,
    transport: &dyn MailTransport,
) -> Result<Option<MailOutcome>, AppError> {
    let invalid = || AppError::new(ErrorKind::Invalid, "decode mail job");
    let plaintext = keys
        .open(
            b"mail-job-payload",
            &[claim.project_id.as_bytes(), claim.id.as_bytes()],
            &data.payload_envelope,
        )
        .map_err(|cause| invalid().with_cause(cause))?;
    let payload: Payload =
        serde_json::from_slice(&plaintext).map_err(|cause| invalid().with_cause(cause))?;
    let message = build_message(&data.sender_address, &payload)?;
    let credentials = match (
        &data.username,
        &data.secret_envelope,
        &data.secret_provider_id,
        data.secret_format_version,
    ) {
        (None, None, None, None) => None,
        (Some(username), Some(envelope), Some(provider), Some(format)) => {
            let binding = SecretBinding {
                project: data.smtp_project_id,
                id: data.smtp_configuration_id,
                generation: data.smtp_secret_generation,
                owner: "smtp-configuration",
                purpose: "smtp-password",
            };
            let bytes = open_secret(
                registrations,
                binding.context(deployment, provider.clone(), format)?,
                envelope.clone(),
            )
            .await?;
            let password =
                std::str::from_utf8(&bytes).map_err(|cause| invalid().with_cause(cause))?;
            Some((username.clone(), Zeroizing::new(password.to_owned())))
        }
        _ => return Err(invalid()),
    };
    // Opening a provider secret can await external work. Recheck eligibility before network I/O.
    let Some(current) = outbox::mail_data(pool, claim).await? else {
        return Ok(None);
    };
    let target = SmtpTarget {
        hostname: data.host.clone(),
        port: u16::try_from(data.port).map_err(|_| invalid())?,
        implicit_tls: data.tls_mode == "implicit_tls",
        envelope_from: data.sender_address.clone(),
        recipient: payload.recipient.clone(),
        credentials,
    };
    let policy = current.egress.policy()?;
    transport.send(target, message, &policy).await.map(Some)
}

fn build_message(sender: &str, payload: &Payload) -> Result<Message, AppError> {
    let invalid =
        |cause| AppError::new(ErrorKind::Invalid, "decode stored mail payload").with_cause(cause);
    Message::builder()
        .from(sender.parse().map_err(invalid)?)
        .to(payload.recipient.parse().map_err(invalid)?)
        .subject(&payload.subject)
        .message_id(Some(payload.message_id.clone()))
        .singlepart(SinglePart::plain(payload.text_body.clone()))
        .map_err(|cause| AppError::new(ErrorKind::Invalid, "build mail message").with_cause(cause))
}

fn retry(claim: &Claim, expires_at: OffsetDateTime) -> MailFinish {
    let next = retry_at(claim);
    if claim.attempts < MAX_ATTEMPTS && next < expires_at {
        // Ambiguous acceptance can duplicate a message. Preserve the original Message-ID and
        // never retry once it would outlive the proof.
        MailFinish::Retry(next)
    } else {
        MailFinish::Failed
    }
}

pub(super) fn retry_at(claim: &Claim) -> OffsetDateTime {
    let exponent = u32::try_from(claim.attempts.saturating_sub(1).clamp(0, 6)).unwrap_or(0);
    let base = 4_000_i64 << exponent;
    let random = i64::from(u16::from_be_bytes([
        claim.lease_token.as_bytes()[0],
        claim.lease_token.as_bytes()[1],
    ]));
    OffsetDateTime::now_utc() + time::Duration::milliseconds(base + random * (base / 2) / 65_536)
}

pub(super) struct SecretBinding {
    pub project: Option<Uuid>,
    pub id: Uuid,
    pub generation: i64,
    pub owner: &'static str,
    pub purpose: &'static str,
}

impl SecretBinding {
    pub(super) fn context(
        &self,
        deployment: &DeploymentId,
        provider: String,
        format: i32,
    ) -> Result<ProtectionContext, AppError> {
        let invalid = || AppError::new(ErrorKind::Invalid, "decode configuration secret context");
        let generation = u64::try_from(self.generation).map_err(|_| invalid())?;
        let format = u16::try_from(format).map_err(|_| invalid())?;
        let scope = match self.project {
            Some(project) => {
                Scope::Project(ProjectId::new(project.to_string()).map_err(context_error)?)
            }
            None => Scope::Deployment,
        };
        ProtectionContext::new(ProtectionContextParts {
            version: ContextVersion::V1,
            deployment_id: deployment.clone(),
            scope,
            material_id: MaterialId::new(self.id.to_string()).map_err(context_error)?,
            material_kind: MaterialKind::ConfigurationSecret,
            owner_kind: OwnerKind::new(self.owner).map_err(context_error)?,
            owner_id: OwnerId::new(self.id.to_string()).map_err(context_error)?,
            generation,
            field_purpose: FieldPurpose::new(self.purpose).map_err(context_error)?,
            provider_id: ProviderId::new(provider).map_err(context_error)?,
            provider_format_version: ProviderFormatVersion::new(format).map_err(context_error)?,
        })
        .map_err(context_error)
    }
}

fn context_error(cause: ValueError) -> AppError {
    AppError::new(ErrorKind::Invalid, "decode configuration secret context").with_cause(cause)
}

pub(super) async fn open_secret(
    registrations: &ProviderRegistrations,
    context: ProtectionContext,
    envelope: Vec<u8>,
) -> Result<Zeroizing<Vec<u8>>, AppError> {
    let parts = context.parts();
    let opener = registrations
        .secret_openers()
        .get(&parts.provider_id)
        .filter(|opener| {
            opener
                .supported_format_versions()
                .contains(parts.provider_format_version)
        })
        .ok_or_else(|| AppError::new(ErrorKind::Invalid, "select configuration secret opener"))?;
    let envelope = OpaqueEnvelope::new(envelope).map_err(context_error)?;
    tokio::time::timeout(
        Duration::from_secs(5),
        opener.open(OpenSecretRequest { context, envelope }),
    )
    .await
    .map_err(|_| AppError::new(ErrorKind::Unavailable, "open configuration secret deadline"))?
    .map(owlauth_key_provider::SecretPlaintext::into_zeroizing)
    .map_err(|cause| {
        let kind = if cause.retry_classification() == RetryClassification::Never {
            ErrorKind::Invalid
        } else {
            ErrorKind::Unavailable
        };
        AppError::new(kind, "open configuration secret").with_cause(cause)
    })
}

/// Render copy before sealing the job. SMTP retries transmit the stored UTF-8 message.
pub(crate) fn proof_copy(
    locale: owlauth_types::presentation::HostedLocale,
    mode: owlauth_types::runtime::EmailProofMode,
    proof: &str,
) -> (&'static str, String) {
    use owlauth_types::{presentation::HostedLocale as Lang, runtime::EmailProofMode as Mode};
    let (subject, otp, link, ignore) = match locale {
        Lang::En => (
            "Verify your email",
            "Your verification code:",
            "Continue verifying your email:",
            "If you did not request this message, ignore it.",
        ),
        Lang::ZhCn => (
            "验证你的邮箱",
            "你的验证码：",
            "点击链接继续验证邮箱：",
            "如果不是你发起的请求，请忽略此邮件。",
        ),
        Lang::ZhTw => (
            "驗證你的電子郵件地址",
            "你的驗證碼：",
            "點選連結繼續驗證電子郵件地址：",
            "如果你沒有提出這項要求，請忽略這封郵件。",
        ),
        Lang::Ja => (
            "メールアドレスを確認してください",
            "確認コード：",
            "リンクを開いてメールアドレスの確認を続けてください：",
            "このメールに心当たりがない場合は、無視してください。",
        ),
        Lang::Ko => (
            "이메일 주소를 확인해 주세요",
            "인증 코드:",
            "링크를 열어 이메일 주소 인증을 계속하세요:",
            "요청하신 적이 없다면 이 메일을 무시해 주세요.",
        ),
        Lang::Es => (
            "Verifica tu correo electrónico",
            "Tu código de verificación:",
            "Abre el enlace para seguir verificando tu correo:",
            "Si no has solicitado este mensaje, puedes ignorarlo.",
        ),
        Lang::PtBr => (
            "Confirme seu e-mail",
            "Seu código de verificação:",
            "Abra o link para continuar a verificação do seu e-mail:",
            "Se você não solicitou esta mensagem, ignore-a.",
        ),
        Lang::Fr => (
            "Vérifiez votre adresse e-mail",
            "Votre code de vérification :",
            "Ouvrez le lien pour continuer à vérifier votre adresse e-mail :",
            "Si vous n’avez pas demandé ce message, ignorez-le.",
        ),
        Lang::De => (
            "Bestätigen Sie Ihre E-Mail-Adresse",
            "Ihr Bestätigungscode:",
            "Öffnen Sie den Link, um Ihre E-Mail-Adresse zu bestätigen:",
            "Wenn Sie diese Nachricht nicht angefordert haben, ignorieren Sie sie.",
        ),
        Lang::Ar => (
            "تحقّق من عنوان بريدك الإلكتروني",
            "رمز التحقّق:",
            "افتح الرابط لمتابعة التحقّق من عنوان بريدك الإلكتروني:",
            "إذا لم تطلب هذه الرسالة، فتجاهلها.",
        ),
    };
    let introduction = match mode {
        Mode::Otp => otp,
        Mode::MagicLink => link,
    };
    let body = if locale == Lang::Ar && mode == Mode::Otp {
        format!("{introduction}\n\n\u{2066}{proof}\u{2069}\n\n{ignore}")
    } else {
        // A standalone URL forms its own LTR paragraph; don't put bidi controls in autolinks.
        format!("{introduction}\n\n{proof}\n\n{ignore}")
    };
    (subject, body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use owlauth_types::{presentation::HostedLocale as Lang, runtime::EmailProofMode as Mode};

    #[test]
    fn every_locale_renders_both_proof_modes() {
        let locales = [
            Lang::En,
            Lang::ZhCn,
            Lang::ZhTw,
            Lang::Ja,
            Lang::Ko,
            Lang::Es,
            Lang::PtBr,
            Lang::Fr,
            Lang::De,
            Lang::Ar,
        ];
        let mut subjects = std::collections::HashSet::new();
        let link = "https://auth.example/auth/email/confirm/test?lang=ar#test";
        for locale in locales {
            let (subject, otp) = proof_copy(locale, Mode::Otp, "123456");
            let (magic_subject, magic) = proof_copy(locale, Mode::MagicLink, link);
            assert_eq!(subject, magic_subject);
            assert!(subjects.insert(subject));
            assert!(!subject.contains(['\r', '\n']));
            let code = if locale == Lang::Ar {
                "\u{2066}123456\u{2069}"
            } else {
                "123456"
            };
            assert!(otp.lines().any(|line| line == code));
            assert!(magic.lines().any(|line| line == link));
        }
    }

    #[test]
    fn localized_body_is_utf8_mime() {
        let (subject, text_body) = proof_copy(Lang::Ja, Mode::Otp, "123456");
        let message = build_message(
            "test@example.com",
            &Payload {
                message_id: "<test@example.com>".into(),
                recipient: "recipient@example.com".into(),
                subject: subject.into(),
                text_body,
            },
        )
        .unwrap();
        let formatted = String::from_utf8(message.formatted()).unwrap();
        assert!(formatted.contains("MIME-Version: 1.0\r\n"));
        assert!(
            formatted
                .to_ascii_lowercase()
                .contains("content-type: text/plain; charset=utf-8\r\n")
        );
        assert!(formatted.contains("Subject: =?utf-8?"));
    }
}
