use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    error::{AppError, ErrorKind},
    providers::egress::EgressPolicy,
};

#[derive(sqlx::FromRow)]
pub(crate) struct Claim {
    pub project_id: Uuid,
    pub id: Uuid,
    pub lease_token: Uuid,
    pub attempts: i32,
}

pub(crate) async fn next_due_mail(pool: &PgPool) -> Result<Option<OffsetDateTime>, AppError> {
    Ok(sqlx::query_scalar(
        "SELECT min(CASE WHEN status = 'pending' THEN next_attempt_at
                         ELSE COALESCE(lease_until, next_attempt_at) END)
         FROM mail_jobs WHERE status IN ('pending', 'sending')",
    )
    .fetch_one(pool)
    .await?)
}

pub(crate) async fn next_due_webhook(pool: &PgPool) -> Result<Option<OffsetDateTime>, AppError> {
    Ok(sqlx::query_scalar(
        "SELECT min(CASE WHEN status = 'pending' THEN next_attempt_at
                         ELSE COALESCE(lease_until, next_attempt_at) END)
         FROM webhook_deliveries WHERE status IN ('pending', 'sending')",
    )
    .fetch_one(pool)
    .await?)
}

pub(crate) async fn next_due_signing_key_operation(
    pool: &PgPool,
) -> Result<Option<OffsetDateTime>, AppError> {
    Ok(sqlx::query_scalar(
        "SELECT min(GREATEST(o.next_attempt_at, o.lease_until))
         FROM signing_key_operations o JOIN projects p ON p.id = o.project_id
         WHERE o.status IN ('pending', 'cleanup_pending')
           AND (o.status = 'cleanup_pending' OR p.status <> 'deleting')",
    )
    .fetch_one(pool)
    .await?)
}

pub(crate) async fn next_due_deleting_project(
    pool: &PgPool,
) -> Result<Option<OffsetDateTime>, AppError> {
    // Cleanup-pending projects are scheduled by the signing queue. Blocked cleanup requires
    // operator intervention; reporting it as due would spin both workers and schedulers.
    Ok(sqlx::query_scalar(
        "SELECT min(GREATEST(p.deletion_requested_at, leases.until))
         FROM projects p
         LEFT JOIN LATERAL (SELECT max(o.lease_until) AS until FROM signing_key_operations o
                            WHERE o.project_id = p.id AND o.lease_until > now()) leases ON true
         WHERE p.status = 'deleting' AND NOT EXISTS (
             SELECT 1 FROM signing_key_operations o WHERE o.project_id = p.id
             AND o.status IN ('cleanup_blocked', 'cleanup_pending'))",
    )
    .fetch_one(pool)
    .await?)
}

/// Prefer projects with fewer live leases, and leave capacity for newly due projects.
pub(crate) async fn claim_mail(pool: &PgPool) -> Result<Option<Claim>, AppError> {
    Ok(sqlx::query_as(
        "WITH due AS (
             SELECT m.project_id, m.id
             FROM mail_jobs m
             CROSS JOIN LATERAL (
                 SELECT count(*) AS active FROM mail_jobs x
                 WHERE x.project_id = m.project_id AND x.status = 'sending' AND x.lease_until > now()
             ) load
             WHERE m.status IN ('pending', 'sending') AND m.next_attempt_at <= now()
               AND (m.status = 'pending' OR m.lease_until <= now()) AND load.active < 2
             ORDER BY load.active, m.next_attempt_at, m.project_id, m.id
             LIMIT 1 FOR UPDATE OF m SKIP LOCKED
         ) UPDATE mail_jobs m SET status = 'sending', attempts = m.attempts + 1,
             lease_token = $1, lease_until = now() + interval '2 minutes'
           FROM due WHERE (m.project_id, m.id) = (due.project_id, due.id)
           RETURNING m.project_id, m.id, m.lease_token, m.attempts",
    )
    .bind(Uuid::new_v4())
    .fetch_optional(pool)
    .await?)
}

#[derive(sqlx::FromRow)]
pub(crate) struct MailData {
    pub expires_at: OffsetDateTime,
    pub payload_envelope: Vec<u8>,
    pub smtp_configuration_id: Uuid,
    pub smtp_project_id: Option<Uuid>,
    pub smtp_secret_generation: i64,
    pub host: String,
    pub port: i32,
    pub tls_mode: String,
    pub sender_address: String,
    pub username: Option<String>,
    pub secret_envelope: Option<Vec<u8>>,
    pub secret_provider_id: Option<String>,
    pub secret_format_version: Option<i32>,
    #[sqlx(flatten)]
    pub egress: DeliveryEgress,
}

pub(crate) async fn mail_data(pool: &PgPool, claim: &Claim) -> Result<Option<MailData>, AppError> {
    Ok(sqlx::query_as(
        "SELECT m.expires_at, m.payload_envelope, m.smtp_configuration_id,
                s.project_id AS smtp_project_id, s.secret_generation AS smtp_secret_generation,
                s.host, s.port, s.tls_mode, s.sender_address,
                s.username, s.secret_envelope, s.secret_provider_id, s.secret_format_version,
                CASE p.provider_egress_mode WHEN 'allowlist' THEN p.provider_egress_allowed_origins END AS origins,
                p.provider_egress_allowlist::text[] AS networks
         FROM mail_jobs m JOIN smtp_configurations s ON s.id = m.smtp_configuration_id
         JOIN projects p ON p.id = m.project_id
         WHERE m.project_id = $1 AND m.id = $2 AND m.lease_token = $3 AND m.status = 'sending'
           AND m.lease_until > now() AND m.expires_at > now() AND m.payload_envelope IS NOT NULL
           AND (m.challenge_id IS NULL OR EXISTS (
               SELECT 1 FROM email_challenges c
               WHERE (c.project_id, c.id) = (m.project_id, m.challenge_id)
                 AND c.consumed_at IS NULL AND c.attempts < 5 AND c.expires_at > now()
           ))
           AND s.security_revision = m.smtp_security_revision AND s.status = 'active'
           AND (s.project_id IS NULL OR s.project_id = m.project_id) AND p.status = 'active'",
    )
    .bind(claim.project_id).bind(claim.id).bind(claim.lease_token)
    .fetch_optional(pool)
    .await?)
}

pub(crate) enum MailFinish {
    Sent,
    Failed,
    Cancelled,
    Retry(OffsetDateTime),
}

pub(crate) async fn finish_mail(
    pool: &PgPool,
    claim: &Claim,
    finish: MailFinish,
) -> Result<Option<String>, AppError> {
    let (status, next) = match finish {
        MailFinish::Sent => ("sent", None),
        MailFinish::Failed => ("failed", None),
        MailFinish::Cancelled => ("cancelled", None),
        MailFinish::Retry(at) => ("pending", Some(at)),
    };
    Ok(sqlx::query_scalar(
        "WITH owned AS (
             SELECT m.project_id, m.id,
                    CASE WHEN m.expires_at <= now() OR p.status <> 'active' OR s.status <> 'active'
                        OR s.security_revision <> m.smtp_security_revision
                        OR (s.project_id IS NOT NULL AND s.project_id <> m.project_id) THEN 'cancelled'
                    WHEN $4 = 'pending' AND $5 >= m.expires_at THEN 'failed' ELSE $4 END AS result
             FROM mail_jobs m JOIN smtp_configurations s ON s.id = m.smtp_configuration_id
             JOIN projects p ON p.id = m.project_id
             WHERE m.project_id = $1 AND m.id = $2 AND m.lease_token = $3 AND m.status = 'sending'
         ) UPDATE mail_jobs m SET status = owned.result,
             next_attempt_at = CASE WHEN owned.result = 'pending' THEN $5 ELSE now() END,
             payload_envelope = CASE WHEN owned.result = 'pending' THEN m.payload_envelope END,
             lease_token = NULL, lease_until = NULL
           FROM owned WHERE (m.project_id, m.id) = (owned.project_id, owned.id) AND m.lease_token = $3
           RETURNING m.status",
    )
    .bind(claim.project_id).bind(claim.id).bind(claim.lease_token).bind(status).bind(next)
    .fetch_optional(pool).await?)
}

pub(crate) async fn claim_webhook(pool: &PgPool) -> Result<Option<Claim>, AppError> {
    Ok(sqlx::query_as(
        "WITH due AS (
             SELECT w.project_id, w.id
             FROM webhook_deliveries w
             CROSS JOIN LATERAL (
                 SELECT count(*) AS project_active,
                        count(*) FILTER (WHERE x.endpoint_id = w.endpoint_id) AS endpoint_active
                 FROM webhook_deliveries x
                 WHERE x.project_id = w.project_id AND x.status = 'sending' AND x.lease_until > now()
             ) load
             WHERE w.status IN ('pending', 'sending') AND w.next_attempt_at <= now()
               AND (w.status = 'pending' OR w.lease_until <= now())
               AND load.project_active < 4 AND load.endpoint_active < 2
             ORDER BY load.project_active, load.endpoint_active, w.next_attempt_at, w.project_id, w.id
             LIMIT 1 FOR UPDATE OF w SKIP LOCKED
         ) UPDATE webhook_deliveries w SET status = 'sending', attempts = w.attempts + 1,
             lease_token = $1, lease_until = now() + interval '2 minutes'
           FROM due WHERE (w.project_id, w.id) = (due.project_id, due.id)
           RETURNING w.project_id, w.id, w.lease_token, w.attempts",
    )
    .bind(Uuid::new_v4())
    .fetch_optional(pool)
    .await?)
}

#[derive(sqlx::FromRow)]
pub(crate) struct WebhookData {
    pub event_id: Uuid,
    pub body: String,
    pub verified_email_envelope: Option<Vec<u8>>,
    pub endpoint_id: Uuid,
    pub url: String,
    pub security_revision: i64,
    pub secret_generation: i64,
    pub secret_envelope: Vec<u8>,
    pub secret_provider_id: String,
    pub secret_format_version: i32,
    pub previous_secret_envelope: Option<Vec<u8>>,
    pub previous_secret_provider_id: Option<String>,
    pub previous_secret_format_version: Option<i32>,
    pub previous_secret_expires_at: Option<OffsetDateTime>,
    #[sqlx(flatten)]
    pub egress: DeliveryEgress,
}

pub(crate) async fn webhook_data(
    pool: &PgPool,
    claim: &Claim,
) -> Result<Option<WebhookData>, AppError> {
    Ok(sqlx::query_as(
        "SELECT w.event_id, e.payload::text AS body, e.verified_email_envelope, w.endpoint_id, h.url, h.security_revision,
                h.secret_generation, h.secret_envelope, h.secret_provider_id, h.secret_format_version,
                h.previous_secret_envelope, h.previous_secret_provider_id, h.previous_secret_format_version, h.previous_secret_expires_at,
                CASE p.provider_egress_mode WHEN 'allowlist' THEN p.provider_egress_allowed_origins END AS origins,
                p.provider_egress_allowlist::text[] AS networks
         FROM webhook_deliveries w JOIN webhook_events e ON (e.project_id, e.id) = (w.project_id, w.event_id)
         JOIN webhook_endpoints h ON (h.project_id, h.id) = (w.project_id, w.endpoint_id)
         JOIN applications a ON (a.project_id, a.id) = (w.project_id, w.application_id)
         JOIN projects p ON p.id = w.project_id
         WHERE w.project_id = $1 AND w.id = $2 AND w.lease_token = $3 AND w.status = 'sending'
           AND w.lease_until > now() AND h.secret_envelope IS NOT NULL
           AND ((e.event_type = 'webhook.test' AND h.status IN ('draft', 'active'))
                OR (h.status = 'active' AND e.event_type = ANY(h.event_types))) AND a.status = 'active' AND p.status = 'active'",
    )
    .bind(claim.project_id).bind(claim.id).bind(claim.lease_token)
    .fetch_optional(pool)
    .await?)
}

#[derive(sqlx::FromRow)]
pub(crate) struct DeliveryEgress {
    origins: Option<Vec<String>>,
    networks: Vec<String>,
}

impl DeliveryEgress {
    pub(crate) fn policy(self) -> Result<EgressPolicy, AppError> {
        Ok(EgressPolicy {
            origins: self.origins,
            ip_allowlist: self
                .networks
                .iter()
                .map(|network| network.parse())
                .collect::<Result<_, _>>()
                .map_err(|error| {
                    AppError::new(ErrorKind::Internal, "parse stored egress policy")
                        .with_cause(error)
                })?,
        })
    }
}

pub(crate) enum WebhookFinish {
    Delivered(u16, i64),
    Failed(Option<u16>),
    Cancelled,
    Retry(OffsetDateTime, Option<u16>),
}

pub(crate) async fn finish_webhook(
    pool: &PgPool,
    claim: &Claim,
    finish: WebhookFinish,
) -> Result<bool, AppError> {
    let (status, next, http_status, tested_revision) = match finish {
        WebhookFinish::Delivered(code, revision) => ("delivered", None, Some(code), Some(revision)),
        WebhookFinish::Failed(code) => ("failed", None, code, None),
        WebhookFinish::Cancelled => ("cancelled", None, None, None),
        WebhookFinish::Retry(at, code) => ("pending", Some(at), code, None),
    };
    Ok(sqlx::query_scalar(
        "WITH finished AS (
             UPDATE webhook_deliveries SET status = $4, next_attempt_at = COALESCE($5, now()),
                 last_http_status = $6, lease_token = NULL, lease_until = NULL
             WHERE project_id = $1 AND id = $2 AND lease_token = $3 AND status = 'sending'
             RETURNING project_id, application_id, endpoint_id, event_id
         ), tested AS (
             UPDATE webhook_endpoints h SET last_test_at = now()
             FROM finished f JOIN webhook_events e ON (e.project_id, e.id) = (f.project_id, f.event_id)
             WHERE (h.project_id, h.application_id, h.id) = (f.project_id, f.application_id, f.endpoint_id)
               AND e.event_type = 'webhook.test' AND h.security_revision = $7
               AND h.status IN ('draft', 'active')
         ) SELECT EXISTS (SELECT 1 FROM finished)",
    )
    .bind(claim.project_id).bind(claim.id).bind(claim.lease_token).bind(status).bind(next)
    .bind(http_status.and_then(|code| i16::try_from(code).ok())).bind(tested_revision)
    .fetch_one(pool).await?)
}

use crate::{ProviderRegistrations, maintenance::short_transaction};
use owlauth_key_provider::{
    ContextVersion, DeploymentId, DestroyOutcome, DestroySigningKeyRequest, FieldPurpose,
    InspectSigningKeyRequest, MaterialId, MaterialKind, OpaqueHandle, OperationId, OwnerId,
    OwnerKind, ProjectId, ProtectionContext, ProtectionContextParts, ProviderErrorClass,
    ProviderFormatVersion, ProviderId, ProvisionSigningKeyRequest, ProvisionedSigningKey,
    RetryClassification, Scope, SigningAlgorithm, SigningKeyProvisioner,
    SigningProvisioningSemantics,
};

const CUSTODY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const PROJECT_DELETE_BATCH: i64 = 250;

#[derive(sqlx::FromRow)]
struct SigningOperation {
    project_id: Uuid,
    id: Uuid,
    lease_token: Uuid,
    persisted_key_id: Option<Uuid>,
    key_id: Option<String>,
    provider_id: String,
    format: i32,
    signing_handle: Option<Vec<u8>>,
    status: String,
}

pub(crate) async fn reconcile_signing_key_operations(
    pool: &PgPool,
    registrations: &ProviderRegistrations,
    deployment: &DeploymentId,
) -> Result<bool, AppError> {
    let operation: Option<SigningOperation> = sqlx::query_as(
        "WITH due AS (
             SELECT o.project_id, o.id, k.key_id, k.signing_handle
             FROM signing_key_operations o JOIN projects p ON p.id = o.project_id
             LEFT JOIN project_signing_keys k ON (k.project_id, k.id) = (o.project_id, o.signing_key_id)
                 AND k.provider_id = o.provider_id AND k.provider_format_version = o.provider_format_version
             WHERE (o.status = 'cleanup_pending' OR (o.status = 'pending' AND p.status <> 'deleting'))
               AND o.next_attempt_at <= now() AND (o.lease_until IS NULL OR o.lease_until <= now())
             ORDER BY o.next_attempt_at, o.project_id, o.id LIMIT 1 FOR UPDATE OF o SKIP LOCKED
         ) UPDATE signing_key_operations o SET lease_token = $1, lease_until = now() + interval '2 minutes',
                next_attempt_at = GREATEST(now(), o.created_at + interval '1 microsecond')
           FROM due WHERE (o.project_id, o.id) = (due.project_id, due.id)
           RETURNING o.project_id, o.id, o.lease_token, o.provider_id, o.provider_format_version AS format,
                     o.signing_key_id AS persisted_key_id, due.key_id, due.signing_handle, o.status",
    ).bind(Uuid::new_v4()).fetch_optional(pool).await?;
    let Some(operation) = operation else {
        return Ok(false);
    };
    let finish = match operation.material(registrations, deployment) {
        Ok((provider, context)) => {
            tokio::time::timeout(CUSTODY_TIMEOUT, operation.execute(provider, context))
                .await
                .unwrap_or(SigningFinish::Retry)
        }
        Err(error) => {
            error.log();
            SigningFinish::Blocked
        }
    };
    operation.finish(pool, finish).await?;
    Ok(true)
}

enum SigningFinish {
    Provisioned(ProvisionedSigningKey),
    Destroyed,
    Blocked,
    Retry,
}

impl SigningOperation {
    fn material<'a>(
        &self,
        registrations: &'a ProviderRegistrations,
        deployment: &DeploymentId,
    ) -> Result<(&'a dyn SigningKeyProvisioner, ProtectionContext), AppError> {
        let invalid = || AppError::new(ErrorKind::Invalid, "decode signing operation material");
        let parse = |cause| invalid().with_cause(cause);
        let id = ProviderId::new(self.provider_id.clone()).map_err(parse)?;
        let format = ProviderFormatVersion::new(u16::try_from(self.format).map_err(|_| invalid())?)
            .map_err(parse)?;
        let provider = registrations
            .signing_provisioners()
            .get(&id)
            .ok_or_else(invalid)?;
        let capabilities = provider.capabilities();
        if provider.provisioning_semantics() != SigningProvisioningSemantics::StableOperation
            || !capabilities.format_versions().contains(format)
            || !capabilities.supports_algorithm(SigningAlgorithm::Ed25519)
        {
            return Err(invalid());
        }
        if self.persisted_key_id.is_some() && self.key_id.is_none() {
            return Err(invalid());
        }
        let (key_row_id, key_id) = self.key_identity();
        let context = ProtectionContext::new(ProtectionContextParts {
            version: ContextVersion::V1,
            deployment_id: deployment.clone(),
            scope: Scope::Project(ProjectId::new(self.project_id.to_string()).map_err(parse)?),
            material_id: MaterialId::new(key_row_id.to_string()).map_err(parse)?,
            material_kind: MaterialKind::SigningKey,
            owner_kind: OwnerKind::new("project-signing-key").map_err(parse)?,
            owner_id: OwnerId::new(key_id).map_err(parse)?,
            generation: 1,
            field_purpose: FieldPurpose::new("signing-key").map_err(parse)?,
            provider_id: id,
            provider_format_version: format,
        })
        .map_err(parse)?;
        Ok((provider.as_ref(), context))
    }

    fn key_identity(&self) -> (Uuid, String) {
        (
            self.persisted_key_id.unwrap_or(self.id),
            self.key_id.clone().unwrap_or_else(|| self.id.to_string()),
        )
    }

    async fn execute(
        &self,
        provider: &dyn SigningKeyProvisioner,
        context: ProtectionContext,
    ) -> SigningFinish {
        let operation_id = OperationId::new(self.id.to_string()).expect("UUID text is bounded");
        let algorithm = SigningAlgorithm::Ed25519;
        let cleanup = self.status == "cleanup_pending";
        let provisioned = if let (true, Some(handle)) = (cleanup, &self.signing_handle) {
            match OpaqueHandle::new(handle.clone()) {
                Ok(handle) => return destroy(provider, context, handle).await,
                Err(_) => return SigningFinish::Blocked,
            }
        } else {
            provider
                .inspect(InspectSigningKeyRequest {
                    operation_id: operation_id.clone(),
                    algorithm,
                    context: context.clone(),
                })
                .await
        };
        match provisioned {
            Ok(key) if cleanup => destroy(provider, context, key.handle).await,
            Ok(key) => SigningFinish::Provisioned(key),
            Err(error)
                if error.class() == ProviderErrorClass::NotFound
                    && error.retry_classification() == RetryClassification::ExactInputSafe =>
            {
                if cleanup {
                    // A timed-out or crashed provision may still complete at the provider.
                    // An inspection miss cannot prove that the external effect is absent forever.
                    SigningFinish::Retry
                } else {
                    match provider
                        .provision(ProvisionSigningKeyRequest {
                            operation_id,
                            algorithm,
                            context,
                        })
                        .await
                    {
                        Ok(key) => SigningFinish::Provisioned(key),
                        Err(error)
                            if error.retry_classification() != RetryClassification::Never =>
                        {
                            SigningFinish::Retry
                        }
                        Err(_) => SigningFinish::Blocked,
                    }
                }
            }
            Err(error) if error.retry_classification() != RetryClassification::Never => {
                SigningFinish::Retry
            }
            Err(_) => SigningFinish::Blocked,
        }
    }

    async fn finish(&self, pool: &PgPool, finish: SigningFinish) -> Result<(), AppError> {
        let mut tx = short_transaction(pool).await?;
        let project_status: Option<String> =
            sqlx::query_scalar("SELECT status FROM projects WHERE id = $1 FOR UPDATE")
                .bind(self.project_id)
                .fetch_optional(&mut *tx)
                .await?;
        let deleting = project_status.as_deref() == Some("deleting");
        let status = match &finish {
            SigningFinish::Provisioned(_) if deleting => "cleanup_pending",
            SigningFinish::Provisioned(_) => "complete",
            SigningFinish::Destroyed => "destroyed",
            SigningFinish::Blocked => "cleanup_blocked",
            SigningFinish::Retry => &self.status,
        };
        let updated = sqlx::query(
            "UPDATE signing_key_operations SET status = $4, lease_token = NULL, lease_until = NULL,
                    next_attempt_at = CASE WHEN $4 = $5 THEN now() + interval '30 seconds' ELSE now() END
             WHERE project_id = $1 AND id = $2 AND lease_token = $3",
        ).bind(self.project_id).bind(self.id).bind(self.lease_token).bind(status).bind(&self.status)
            .execute(&mut *tx).await?;
        if updated.rows_affected() != 0 {
            match finish {
                SigningFinish::Provisioned(key) => {
                    self.persist_provisioned(&mut tx, key, deleting).await?;
                }
                SigningFinish::Destroyed => {
                    sqlx::query("UPDATE project_signing_keys SET signing_handle = NULL, status = 'revoked',
                            revoked_at = COALESCE(revoked_at, now()) WHERE project_id = $1 AND id = $2")
                        .bind(self.project_id).bind(self.persisted_key_id).execute(&mut *tx).await?;
                }
                SigningFinish::Retry | SigningFinish::Blocked => (),
            }
        }
        tx.commit().await?;
        Ok(())
    }

    async fn persist_provisioned(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        key: ProvisionedSigningKey,
        deleting: bool,
    ) -> Result<(), AppError> {
        let (key_row, key_id) = self.key_identity();
        let status = if deleting { "revoked" } else { "active" };
        if !deleting {
            sqlx::query(
                "UPDATE project_signing_keys SET status = 'verify_only',
                    verify_until = now() + interval '3660 seconds'
                 WHERE project_id = $1 AND status = 'active' AND id <> $2",
            )
            .bind(self.project_id)
            .bind(key_row)
            .execute(&mut **tx)
            .await?;
        }
        let handle = key.handle.into_zeroizing();
        let saved = sqlx::query("INSERT INTO project_signing_keys
            (project_id, id, key_id, provider_id, provider_format_version, signing_handle, public_key, status, activates_at, revoked_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8,
                 CASE WHEN $8 = 'active' THEN now() END, CASE WHEN $8 = 'revoked' THEN now() END)
            ON CONFLICT (project_id, id) DO UPDATE SET signing_handle = EXCLUDED.signing_handle,
                public_key = EXCLUDED.public_key, status = EXCLUDED.status,
                activates_at = EXCLUDED.activates_at, revoked_at = EXCLUDED.revoked_at
            WHERE project_signing_keys.provider_id = EXCLUDED.provider_id
              AND project_signing_keys.provider_format_version = EXCLUDED.provider_format_version
              AND project_signing_keys.key_id = EXCLUDED.key_id
              AND (project_signing_keys.signing_handle IS NULL OR
                   (project_signing_keys.signing_handle = EXCLUDED.signing_handle AND project_signing_keys.public_key = EXCLUDED.public_key))")
            .bind(self.project_id).bind(key_row).bind(key_id).bind(&self.provider_id).bind(self.format)
            .bind(handle.as_slice()).bind(key.public_key.as_bytes()).bind(status).execute(&mut **tx).await?;
        if saved.rows_affected() != 1 {
            return Err(AppError::new(
                ErrorKind::Conflict,
                "persist reconciled signing key",
            ));
        }
        sqlx::query("UPDATE signing_key_operations SET signing_key_id = $3 WHERE project_id = $1 AND id = $2")
            .bind(self.project_id).bind(self.id).bind(key_row).execute(&mut **tx).await?;
        Ok(())
    }
}

async fn destroy(
    provider: &dyn SigningKeyProvisioner,
    context: ProtectionContext,
    handle: OpaqueHandle,
) -> SigningFinish {
    match provider
        .destroy(DestroySigningKeyRequest {
            algorithm: SigningAlgorithm::Ed25519,
            context,
            handle,
        })
        .await
    {
        Ok(DestroyOutcome::Destroyed | DestroyOutcome::AlreadyAbsent) => SigningFinish::Destroyed,
        Err(error) if error.retry_classification() != RetryClassification::Never => {
            SigningFinish::Retry
        }
        _ => SigningFinish::Blocked,
    }
}

/// Stage external destruction before removing any row needed to reconstruct its exact provider input.
pub(crate) async fn finalize_deleting_projects(
    pool: &PgPool,
    registrations: &ProviderRegistrations,
) -> Result<bool, AppError> {
    let mut tx = short_transaction(pool).await?;
    // A blocked project cannot head-of-line block another project.
    let selected: Option<Uuid> = sqlx::query_scalar(
        "SELECT p.id FROM projects p WHERE p.status = 'deleting'
         AND NOT EXISTS (SELECT 1 FROM signing_key_operations o WHERE o.project_id = p.id
             AND (o.status IN ('cleanup_blocked', 'cleanup_pending') OR o.lease_until > now()))
         ORDER BY p.deletion_requested_at, p.id LIMIT 1 FOR UPDATE OF p SKIP LOCKED",
    )
    .fetch_optional(&mut *tx)
    .await?;
    let Some(project) = selected else {
        return Ok(false);
    };
    if !stage_destroy(&mut tx, project).await?
        && redact_local_material(&mut tx, project, registrations).await?
    {
        remove_project_batch(&mut tx, project).await?;
    }
    tx.commit().await?;
    Ok(true)
}

async fn stage_destroy(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    project: Uuid,
) -> Result<bool, AppError> {
    // Creation defaults share transaction time. Claim advances next_attempt_at before any
    // provider call, so only a never-claimed operation can be retired without provider proof.
    sqlx::query(
        "UPDATE signing_key_operations o SET status = CASE
                WHEN o.status = 'pending' AND o.signing_key_id IS NULL AND o.lease_token IS NULL
                    AND o.next_attempt_at = o.created_at THEN 'destroyed' ELSE 'cleanup_pending' END,
                next_attempt_at = now(),
                lease_token = NULL, lease_until = NULL WHERE o.project_id = $1 AND o.id IN (
             SELECT id FROM signing_key_operations WHERE project_id = $1 AND status IN ('pending', 'complete')
                  AND (lease_until IS NULL OR lease_until <= now()) ORDER BY id LIMIT $2 FOR UPDATE SKIP LOCKED)",
    ).bind(project).bind(PROJECT_DELETE_BATCH).execute(&mut **tx).await?;
    Ok(sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM signing_key_operations WHERE project_id = $1 AND status <> 'destroyed')")
        .bind(project).fetch_one(&mut **tx).await?)
}

async fn redact_local_material(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    project: Uuid,
    registrations: &ProviderRegistrations,
) -> Result<bool, AppError> {
    let local: Vec<_> = registrations
        .signing_provisioners()
        .iter()
        .filter(|(_, provider)| {
            provider.provisioning_semantics() == SigningProvisioningSemantics::StatelessHandle
        })
        .map(|(id, _)| id.as_str())
        .collect();
    if sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM project_signing_keys WHERE project_id = $1
            AND NOT (provider_id = ANY($2)) AND signing_handle IS NOT NULL)",
    )
    .bind(project)
    .bind(&local)
    .fetch_one(&mut **tx)
    .await?
    {
        return Err(AppError::new(
            ErrorKind::Conflict,
            "external signing material has no destruction proof",
        ));
    }
    for (table, eligible, redact) in [
        (
            "project_signing_keys",
            "signing_handle IS NOT NULL",
            "signing_handle = NULL, status = 'revoked', revoked_at = COALESCE(revoked_at, now())",
        ),
        (
            "provider_configurations",
            "secret_envelope IS NOT NULL",
            "secret_envelope = NULL, secret_provider_id = NULL, secret_format_version = NULL",
        ),
        (
            "smtp_configurations",
            "secret_envelope IS NOT NULL",
            "secret_envelope = NULL, secret_provider_id = NULL, secret_format_version = NULL",
        ),
        (
            "webhook_endpoints",
            "secret_envelope IS NOT NULL OR previous_secret_envelope IS NOT NULL",
            "secret_envelope = NULL, secret_provider_id = NULL, secret_format_version = NULL,
                previous_secret_envelope = NULL, previous_secret_provider_id = NULL,
                previous_secret_format_version = NULL, previous_secret_expires_at = NULL",
        ),
        (
            "mail_jobs",
            "payload_envelope IS NOT NULL",
            "payload_envelope = NULL, status = 'cancelled', lease_token = NULL, lease_until = NULL",
        ),
    ] {
        let statement = format!("UPDATE {table} SET {redact} WHERE ctid IN (
            SELECT ctid FROM {table} WHERE project_id = $1 AND ({eligible}) ORDER BY id LIMIT $2 FOR UPDATE SKIP LOCKED)");
        let updated = sqlx::query(sqlx::AssertSqlSafe(statement))
            .bind(project)
            .bind(PROJECT_DELETE_BATCH)
            .execute(&mut **tx)
            .await?;
        if updated.rows_affected() != 0 || project_rows_exist(tx, table, project, eligible).await? {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn project_rows_exist(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    table: &'static str,
    project: Uuid,
    predicate: &'static str,
) -> Result<bool, AppError> {
    let query =
        format!("SELECT EXISTS (SELECT 1 FROM {table} WHERE project_id = $1 AND ({predicate}))");
    Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(query))
        .bind(project)
        .fetch_one(&mut **tx)
        .await?)
}

async fn remove_project_batch(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    project: Uuid,
) -> Result<(), AppError> {
    // Restrict every step to a bounded number of rows, in child-first order. Replay chains must
    // drain from the leaves so ON DELETE CASCADE can never erase an unbounded chain in one step.
    for table in [
        "mail_jobs",
        "provider_callback_states",
        "email_challenges",
        "identity_mutation_slots",
        "identity_mutation_intents",
        "auth_interactions",
        "browser_logout_preparations",
        "refresh_token_generations",
        "application_sessions",
        "project_browser_sessions",
        "webhook_deliveries",
        "webhook_events",
        "webhook_endpoints",
        "application_provider_assignments",
        "application_publishable_keys",
        "application_user_bindings",
        "email_identity_aliases",
        "user_merge_tombstones",
        "user_identities",
        "project_users",
        "provider_configurations",
        "smtp_configurations",
        "signing_key_operations",
        "project_signing_keys",
        "project_server_keys",
        "control_idempotency_records",
        "applications",
        "audit_events",
    ] {
        let predicate = if table == "webhook_deliveries" {
            "NOT EXISTS (SELECT 1 FROM webhook_deliveries r WHERE (r.project_id, r.replay_of) = (t.project_id, t.id))"
        } else {
            "true"
        };
        let query = format!("DELETE FROM {table} WHERE ctid IN (
            SELECT ctid FROM {table} t WHERE project_id = $1 AND ({predicate}) ORDER BY ctid LIMIT $2 FOR UPDATE SKIP LOCKED)");
        let removed = sqlx::query(sqlx::AssertSqlSafe(query))
            .bind(project)
            .bind(PROJECT_DELETE_BATCH)
            .execute(&mut **tx)
            .await?;
        if removed.rows_affected() != 0 || project_rows_exist(tx, table, project, "true").await? {
            return Ok(());
        }
    }
    sqlx::query("DELETE FROM projects WHERE id = $1 AND status = 'deleting'")
        .bind(project)
        .execute(&mut **tx)
        .await?;
    sqlx::query("INSERT INTO audit_events (id, actor, action, resource_id) VALUES ($1, 'maintenance', 'project.deleted', $2)")
        .bind(Uuid::new_v4()).bind(project).execute(&mut **tx).await?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use testcontainers::{
        ContainerAsync, GenericImage, ImageExt,
        core::{IntoContainerPort, WaitFor},
        runners::AsyncRunner,
    };

    use super::*;

    pub(crate) async fn postgres() -> Option<(ContainerAsync<GenericImage>, PgPool)> {
        let container = match GenericImage::new("postgres", "17-bookworm")
            .with_exposed_port(5432.tcp())
            .with_wait_for(WaitFor::message_on_stdout(
                "PostgreSQL init process complete; ready for start up.",
            ))
            .with_wait_for(WaitFor::message_on_stderr(
                "database system is ready to accept connections",
            ))
            .with_env_var("POSTGRES_DB", "owlauth_test")
            .with_env_var("POSTGRES_USER", "owlauth")
            .with_env_var("POSTGRES_PASSWORD", "owlauth_test")
            .start()
            .await
        {
            Ok(container) => container,
            Err(error) => {
                assert!(
                    !std::env::var("OWLAUTH_REQUIRE_DOCKER").is_ok_and(|value| value == "1"),
                    "required PostgreSQL container failed to start: {error}"
                );
                eprintln!("skipping PostgreSQL integration test: {error}");
                return None;
            }
        };
        let options = PgConnectOptions::new_without_pgpass()
            .host(&container.get_host().await.unwrap().to_string())
            .port(container.get_host_port_ipv4(5432).await.unwrap())
            .username("owlauth")
            .password("owlauth_test")
            .database("owlauth_test");
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect_with(options)
            .await
            .unwrap();
        sqlx::migrate!().run(&pool).await.unwrap();
        Some((container, pool))
    }

    pub(crate) async fn project(pool: &PgPool) -> Uuid {
        let project = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO projects (id, public_id, name) VALUES ($1, $1::text, 'test project')",
        )
        .bind(project)
        .execute(pool)
        .await
        .unwrap();
        project
    }

    pub(crate) async fn smtp(pool: &PgPool, project: Uuid) -> Uuid {
        let smtp = Uuid::new_v4();
        sqlx::query("INSERT INTO smtp_configurations (id, project_id, name, host, port, tls_mode, sender_address, status)
                     VALUES ($1, $2, 'relay', 'smtp.test', 465, 'implicit_tls', 'sender@example.com', 'active')")
            .bind(smtp).bind(project).execute(pool).await.unwrap();
        smtp
    }

    pub(crate) async fn mail_job(
        pool: &PgPool,
        project: Uuid,
        smtp: Uuid,
        id: Uuid,
        ciphertext: &[u8],
    ) {
        sqlx::query("INSERT INTO mail_jobs (project_id, id, smtp_configuration_id, smtp_security_revision, payload_envelope, expires_at)
                     VALUES ($1, $2, $3, 1, $4, now() + interval '10 minutes')")
            .bind(project).bind(id).bind(smtp).bind(ciphertext).execute(pool).await.unwrap();
    }

    #[tokio::test]
    async fn skip_locked_lease_reclaim_and_mail_compromise_are_fenced() {
        let Some((_container, pool)) = postgres().await else {
            return;
        };
        let first = project(&pool).await;
        let second = project(&pool).await;
        let first_relay = smtp(&pool, first).await;
        let second_relay = smtp(&pool, second).await;
        let locked = Uuid::new_v4();
        mail_job(&pool, first, first_relay, locked, b"sealed").await;
        let mut blocker = pool.begin().await.unwrap();
        sqlx::query("SELECT id FROM mail_jobs WHERE project_id = $1 AND id = $2 FOR UPDATE")
            .bind(first)
            .bind(locked)
            .execute(&mut *blocker)
            .await
            .unwrap();
        let middle = Uuid::new_v4();
        let last = Uuid::new_v4();
        mail_job(&pool, first, first_relay, middle, b"sealed").await;
        mail_job(&pool, second, second_relay, last, b"sealed").await;
        let (left, right) = tokio::join!(claim_mail(&pool), claim_mail(&pool));
        let (left, right) = (left.unwrap().unwrap(), right.unwrap().unwrap());
        assert_eq!(
            std::collections::BTreeSet::from([left.id, right.id]),
            std::collections::BTreeSet::from([middle, last])
        );
        assert!(claim_mail(&pool).await.unwrap().is_none());
        blocker.rollback().await.unwrap();
        let stale_claim = claim_mail(&pool).await.unwrap().unwrap();
        assert_eq!(stale_claim.id, locked);
        sqlx::query("UPDATE mail_jobs SET lease_until = now() - interval '1 second' WHERE id = $1")
            .bind(locked)
            .execute(&pool)
            .await
            .unwrap();
        let new_claim = claim_mail(&pool).await.unwrap().unwrap();
        assert_eq!(new_claim.id, locked);
        assert_eq!(new_claim.attempts, 2);
        assert_ne!(new_claim.lease_token, stale_claim.lease_token);
        assert!(
            finish_mail(&pool, &stale_claim, MailFinish::Sent)
                .await
                .unwrap()
                .is_none()
        );
        assert!(mail_data(&pool, &new_claim).await.unwrap().is_some());
        sqlx::query("UPDATE smtp_configurations SET status = 'compromised', security_revision = security_revision + 1 WHERE id = $1")
            .bind(first_relay).execute(&pool).await.unwrap();
        assert!(mail_data(&pool, &new_claim).await.unwrap().is_none());
        assert_eq!(
            finish_mail(&pool, &new_claim, MailFinish::Sent)
                .await
                .unwrap()
                .as_deref(),
            Some("cancelled")
        );
        let state: (String, Option<Vec<u8>>, Option<Uuid>) = sqlx::query_as(
            "SELECT status, payload_envelope, lease_token FROM mail_jobs WHERE id = $1",
        )
        .bind(locked)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(state, ("cancelled".into(), None, None));
    }
    #[derive(Default)]
    struct ExternalKey {
        alive: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl SigningKeyProvisioner for ExternalKey {
        fn provider_id(&self) -> ProviderId {
            ProviderId::new("kms").unwrap()
        }

        fn capabilities(&self) -> owlauth_key_provider::SigningProviderCapabilities {
            use owlauth_key_provider::{ProviderFormatVersions, SigningProviderCapabilities};
            SigningProviderCapabilities::new(
                &[SigningAlgorithm::Ed25519],
                ProviderFormatVersions::new(&[ProviderFormatVersion::new(1).unwrap()]).unwrap(),
            )
            .unwrap()
        }

        async fn inspect(
            &self,
            request: InspectSigningKeyRequest,
        ) -> Result<ProvisionedSigningKey, owlauth_key_provider::ProviderError> {
            self.result(&request.operation_id, &request.context)
        }

        async fn provision(
            &self,
            request: ProvisionSigningKeyRequest,
        ) -> Result<ProvisionedSigningKey, owlauth_key_provider::ProviderError> {
            self.alive.store(true, std::sync::atomic::Ordering::SeqCst);
            self.result(&request.operation_id, &request.context)
        }

        async fn destroy(
            &self,
            request: DestroySigningKeyRequest,
        ) -> Result<DestroyOutcome, owlauth_key_provider::ProviderError> {
            assert_eq!(
                request.context.parts().material_kind,
                MaterialKind::SigningKey
            );
            request
                .handle
                .expose(|bytes| assert_eq!(bytes, b"kms handle"));
            assert!(self.alive.swap(false, std::sync::atomic::Ordering::SeqCst));
            Ok(DestroyOutcome::Destroyed)
        }
    }

    impl ExternalKey {
        fn result(
            &self,
            id: &OperationId,
            context: &ProtectionContext,
        ) -> Result<ProvisionedSigningKey, owlauth_key_provider::ProviderError> {
            let operation = std::str::from_utf8(id.as_bytes()).unwrap();
            assert!(Uuid::parse_str(operation).is_ok());
            assert_eq!(context.parts().owner_id.as_str(), operation);
            assert_eq!(context.parts().owner_kind.as_str(), "project-signing-key");
            if self.alive.load(std::sync::atomic::Ordering::SeqCst) {
                Ok(ProvisionedSigningKey {
                    handle: OpaqueHandle::new(b"kms handle".to_vec()).unwrap(),
                    public_key: owlauth_key_provider::SigningPublicKey::new(
                        SigningAlgorithm::Ed25519,
                        vec![5; 32],
                    )
                    .unwrap(),
                })
            } else {
                Err(owlauth_key_provider::ProviderError::new(
                    ProviderErrorClass::NotFound,
                    RetryClassification::ExactInputSafe,
                ))
            }
        }
    }

    #[tokio::test]
    async fn external_key_is_reconciled_then_destroyed_before_batched_project_deletion() {
        let Some((_container, pool)) = postgres().await else {
            return;
        };
        let project_id = project(&pool).await;
        let operation = Uuid::new_v4();
        let external = std::sync::Arc::new(ExternalKey::default());
        let mut providers = ProviderRegistrations::new();
        providers
            .register_signing_provisioner(external.provider_id(), external.clone())
            .unwrap();
        let deployment = DeploymentId::new("test-deployment").unwrap();
        sqlx::query("INSERT INTO signing_key_operations (project_id,id,provider_id,provider_format_version,request_fingerprint,status)
                    VALUES ($1,$2,'kms',1,decode(repeat('00',32),'hex'),'pending')")
            .bind(project_id).bind(operation).execute(&pool).await.unwrap();
        assert!(
            reconcile_signing_key_operations(&pool, &providers, &deployment)
                .await
                .unwrap()
        );
        let state: (String, Vec<u8>, Vec<u8>) = sqlx::query_as("SELECT o.status,k.signing_handle,k.public_key FROM signing_key_operations o JOIN project_signing_keys k ON (k.project_id,k.id)=(o.project_id,o.signing_key_id)")
            .fetch_one(&pool).await.unwrap();
        assert_eq!(
            state,
            ("complete".into(), b"kms handle".to_vec(), vec![5; 32])
        );
        sqlx::query(
            "UPDATE projects SET status='deleting',deletion_requested_at=now() WHERE id=$1",
        )
        .bind(project_id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO project_users (project_id,id) SELECT $1,gen_random_uuid() FROM generate_series(1, $2)")
            .bind(project_id).bind(PROJECT_DELETE_BATCH + 1).execute(&pool).await.unwrap();
        finalize_deleting_projects(&pool, &providers).await.unwrap();
        let state: String =
            sqlx::query_scalar("SELECT status FROM signing_key_operations WHERE id=$1")
                .bind(operation)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(state, "cleanup_pending");
        assert!(external.alive.load(std::sync::atomic::Ordering::SeqCst));
        assert!(
            reconcile_signing_key_operations(&pool, &providers, &deployment)
                .await
                .unwrap()
        );
        assert!(!external.alive.load(std::sync::atomic::Ordering::SeqCst));
        finalize_deleting_projects(&pool, &providers).await.unwrap();
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM project_users")
                .fetch_one(&pool)
                .await
                .unwrap(),
            1
        );
        for _ in 0..5 {
            finalize_deleting_projects(&pool, &providers).await.unwrap();
        }
        let state: (i64,i64) = sqlx::query_as("SELECT (SELECT count(*) FROM projects), (SELECT count(*) FROM audit_events WHERE project_id IS NULL AND action = 'project.deleted')")
            .fetch_one(&pool).await.unwrap();
        assert_eq!(state, (0, 1));
    }

    #[tokio::test]
    async fn deleting_project_retains_ambiguous_external_operation_after_inspection_miss() {
        let Some((_container, pool)) = postgres().await else {
            return;
        };
        let project_id = project(&pool).await;
        let virgin = Uuid::new_v4();
        let attempted = Uuid::new_v4();
        let external = std::sync::Arc::new(ExternalKey::default());
        let mut providers = ProviderRegistrations::new();
        providers
            .register_signing_provisioner(external.provider_id(), external.clone())
            .unwrap();
        let deployment = DeploymentId::new("test-deployment").unwrap();
        sqlx::query("INSERT INTO signing_key_operations (project_id,id,provider_id,provider_format_version,request_fingerprint,status,next_attempt_at)
            VALUES ($1,$2,'kms',1,decode(repeat('00',32),'hex'),'pending',now()),
                   ($1,$3,'kms',1,decode(repeat('00',32),'hex'),'pending',now()+interval '30 seconds')")
            .bind(project_id).bind(virgin).bind(attempted).execute(&pool).await.unwrap();
        sqlx::query(
            "UPDATE projects SET status='deleting',deletion_requested_at=now() WHERE id=$1",
        )
        .bind(project_id)
        .execute(&pool)
        .await
        .unwrap();
        finalize_deleting_projects(&pool, &providers).await.unwrap();
        assert!(
            reconcile_signing_key_operations(&pool, &providers, &deployment)
                .await
                .unwrap()
        );
        let states: (String, String, bool) = sqlx::query_as("SELECT x.status,y.status,y.next_attempt_at > now() FROM signing_key_operations x, signing_key_operations y WHERE x.id=$1 AND y.id=$2")
            .bind(virgin).bind(attempted).fetch_one(&pool).await.unwrap();
        assert_eq!(states, ("destroyed".into(), "cleanup_pending".into(), true));
        finalize_deleting_projects(&pool, &providers).await.unwrap();
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM projects")
                .fetch_one(&pool)
                .await
                .unwrap(),
            1
        );
    }
}
