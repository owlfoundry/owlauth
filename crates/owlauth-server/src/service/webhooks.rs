use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use owlauth_key_provider::DeploymentId;
use reqwest::header::{HeaderMap, HeaderValue};
use sha2::Sha256;
use sqlx::PgPool;
use time::OffsetDateTime;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::mail::{SecretBinding, open_secret, retry_at};
use crate::{
    ProviderRegistrations,
    crypto::VersionedKeyRing,
    db::{
        outbox::{self, Claim, WebhookData, WebhookFinish},
        projections,
    },
    error::{AppError, ErrorKind},
    providers::{WebhookOutcome, WebhookTransport},
    telemetry::Metrics,
};

const MAX_ATTEMPTS: i32 = 8;
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(75);

pub(crate) async fn deliver(
    pool: &PgPool,
    claim: &Claim,
    keys: &VersionedKeyRing,
    registrations: &ProviderRegistrations,
    deployment: &DeploymentId,
    transport: &dyn WebhookTransport,
    metrics: &Metrics,
) -> Result<(), AppError> {
    let start = Instant::now();
    let Some(data) = outbox::webhook_data(pool, claim).await? else {
        return record_finish(pool, claim, WebhookFinish::Cancelled, metrics, start).await;
    };
    let finish = if claim.attempts > MAX_ATTEMPTS {
        WebhookFinish::Failed(None)
    } else {
        let revision = data.security_revision;
        match send(
            pool,
            claim,
            data,
            keys,
            registrations,
            deployment,
            transport,
        )
        .await
        {
            Ok(Some(WebhookOutcome::Delivered(code))) => WebhookFinish::Delivered(code, revision),
            Ok(Some(WebhookOutcome::Permanent(code))) => WebhookFinish::Failed(code),
            Ok(Some(WebhookOutcome::Transient(code))) => retry(claim, code),
            Ok(Some(WebhookOutcome::Ambiguous)) => retry(claim, None),
            Ok(None) => WebhookFinish::Cancelled,
            Err(error) => {
                error.log();
                if error.kind() == ErrorKind::Unavailable {
                    retry(claim, None)
                } else {
                    WebhookFinish::Failed(None)
                }
            }
        }
    };
    record_finish(pool, claim, finish, metrics, start).await
}

async fn record_finish(
    pool: &PgPool,
    claim: &Claim,
    finish: WebhookFinish,
    metrics: &Metrics,
    start: Instant,
) -> Result<(), AppError> {
    let outcome = match finish {
        WebhookFinish::Delivered(..) => "delivered",
        WebhookFinish::Retry(..) => "retry",
        WebhookFinish::Failed(_) => "failed",
        WebhookFinish::Cancelled => "cancelled",
    };
    if outbox::finish_webhook(pool, claim, finish).await? {
        metrics.delivery("webhook", outcome, start);
    }
    Ok(())
}

async fn send(
    pool: &PgPool,
    claim: &Claim,
    mut data: WebhookData,
    keys: &VersionedKeyRing,
    registrations: &ProviderRegistrations,
    deployment: &DeploymentId,
    transport: &dyn WebhookTransport,
) -> Result<Option<WebhookOutcome>, AppError> {
    let binding = SecretBinding {
        project: Some(claim.project_id),
        id: data.endpoint_id,
        generation: data.secret_generation,
        owner: "webhook-endpoint",
        purpose: "webhook-secret",
    };
    let active = {
        let encoded = open_secret(
            registrations,
            binding.context(
                deployment,
                std::mem::take(&mut data.secret_provider_id),
                data.secret_format_version,
            )?,
            std::mem::take(&mut data.secret_envelope),
        )
        .await?;
        decode_webhook_secret(&encoded)?
    };
    let previous = match (
        data.previous_secret_envelope.take(),
        data.previous_secret_provider_id.take(),
        data.previous_secret_format_version,
        data.previous_secret_expires_at,
    ) {
        (Some(envelope), Some(provider), Some(format), Some(expires))
            if expires > OffsetDateTime::now_utc() =>
        {
            let binding = SecretBinding {
                generation: binding.generation - 1,
                ..binding
            };
            let context = binding.context(deployment, provider, format)?;
            let encoded = open_secret(registrations, context, envelope).await?;
            Some((decode_webhook_secret(&encoded)?, expires))
        }
        _ => None,
    };
    // A configuration change while an opener runs must not dispatch to an old URL or use stale keys.
    let Some(current) = outbox::webhook_data(pool, claim).await? else {
        return Ok(None);
    };
    if current.security_revision != data.security_revision
        || current.secret_generation != data.secret_generation
    {
        return Ok(Some(WebhookOutcome::Transient(None)));
    }
    let target = Url::parse(&data.url).map_err(|cause| {
        AppError::new(ErrorKind::Invalid, "parse stored webhook URL").with_cause(cause)
    })?;
    let body = if let Some(envelope) = data.verified_email_envelope {
        let internal = |cause| {
            AppError::new(ErrorKind::Internal, "decode webhook projection").with_cause(cause)
        };
        let clear = keys
            .open(
                b"webhook-projection-email",
                &projections::email_context(&claim.project_id, &data.event_id),
                &envelope,
            )
            .map_err(|cause| {
                AppError::new(ErrorKind::Internal, "open webhook projection email")
                    .with_cause(cause)
            })?;
        let email = std::str::from_utf8(&clear).map_err(|cause| {
            AppError::new(ErrorKind::Internal, "decode webhook projection email").with_cause(cause)
        })?;
        let mut projection: serde_json::Value =
            serde_json::from_str(&data.body).map_err(internal)?;
        projection["projection"]["verified_email"] = serde_json::Value::String(email.to_owned());
        serde_json::to_vec(&projection).map_err(internal)?
    } else {
        data.body.into_bytes()
    };
    let timestamp = OffsetDateTime::now_utc();
    let headers = signed_headers(
        data.event_id,
        timestamp,
        &body,
        active.as_slice(),
        previous
            .as_ref()
            .map(|(secret, expires)| (secret.as_slice(), *expires)),
    );
    let policy = current.egress.policy()?;
    tokio::time::timeout(
        DELIVERY_TIMEOUT,
        transport.deliver(target, headers, body, &policy),
    )
    .await
    .unwrap_or(Ok(WebhookOutcome::Ambiguous))
    .map(Some)
}

fn decode_webhook_secret(encoded: &[u8]) -> Result<Zeroizing<[u8; 32]>, AppError> {
    // Custody stores the base64url text revealed by Control; HMAC uses the decoded key.
    let mut key = Zeroizing::new([0; 32]);
    if !matches!(URL_SAFE_NO_PAD.decode_slice(encoded, key.as_mut()), Ok(32)) {
        return Err(AppError::new(
            ErrorKind::Invalid,
            "decode webhook secret as 32-byte unpadded base64url key",
        ));
    }
    Ok(key)
}

fn retry(claim: &Claim, status: Option<u16>) -> WebhookFinish {
    if claim.attempts < MAX_ATTEMPTS {
        WebhookFinish::Retry(retry_at(claim), status)
    } else {
        WebhookFinish::Failed(status)
    }
}

fn signed_headers(
    event: Uuid,
    timestamp: OffsetDateTime,
    body: &[u8],
    active: &[u8],
    previous: Option<(&[u8], OffsetDateTime)>,
) -> HeaderMap {
    let seconds = timestamp.unix_timestamp().to_string();
    let event = event.to_string();
    let mut signature = digest(active, &seconds, &event, body);
    if let Some((secret, _)) = previous.filter(|(_, expires)| *expires > timestamp) {
        signature.push(',');
        signature.push_str(&digest(secret, &seconds, &event, body));
    }
    let mut headers = HeaderMap::new();
    headers.insert(
        "owlauth-webhook-id",
        HeaderValue::from_str(&event).expect("UUID is ASCII"),
    );
    headers.insert(
        "owlauth-webhook-timestamp",
        HeaderValue::from_str(&seconds).expect("integer is ASCII"),
    );
    headers.insert(
        "owlauth-webhook-signature",
        HeaderValue::from_str(&signature).expect("signature is ASCII"),
    );
    headers
}

fn digest(secret: &[u8], seconds: &str, event: &str, body: &[u8]) -> String {
    let mut hmac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts any key length");
    hmac.update(seconds.as_bytes());
    hmac.update(b".");
    hmac.update(event.as_bytes());
    hmac.update(b".");
    hmac.update(body);
    format!(
        "v1={}",
        URL_SAFE_NO_PAD.encode(hmac.finalize().into_bytes())
    )
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        sync::{Arc, Mutex},
    };

    use async_trait::async_trait;
    use owlauth_key_provider::{
        ConfigurationSecretSealer, ProviderId, SealSecretRequest, SecretPlaintext,
    };

    use super::*;
    use crate::{
        crypto::SoftwareCustodyProvider,
        db::outbox::tests::{postgres, project},
        providers::egress::EgressPolicy,
    };

    const EVENT_ID: &str = "11111111-1111-4111-8111-111111111111";
    const NEW: &[u8; 32] = &[0x9c; 32];
    const OLD: &[u8; 32] = &[0xf6; 32];

    struct Receiver(Mutex<VecDeque<(bool, WebhookOutcome)>>);

    #[async_trait]
    impl WebhookTransport for Receiver {
        async fn deliver(
            &self,
            target: Url,
            headers: HeaderMap,
            body: Vec<u8>,
            _: &EgressPolicy,
        ) -> Result<WebhookOutcome, AppError> {
            let (dual, result) = self
                .0
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected delivery");
            assert_eq!(target.as_str(), "https://webhook.test/events");
            assert_eq!(headers["owlauth-webhook-id"], EVENT_ID);
            let timestamp = headers["owlauth-webhook-timestamp"].to_str().unwrap();
            assert!(timestamp.parse::<i64>().is_ok());
            let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(value["event_id"], EVENT_ID);
            let mut signatures = headers["owlauth-webhook-signature"]
                .to_str()
                .unwrap()
                .split(',');
            for key in [Some(NEW), dual.then_some(OLD)].into_iter().flatten() {
                let encoded = signatures.next().unwrap().strip_prefix("v1=").unwrap();
                let signature = URL_SAFE_NO_PAD.decode(encoded).unwrap();
                let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
                mac.update(format!("{timestamp}.{EVENT_ID}.").as_bytes());
                mac.update(&body);
                mac.verify_slice(&signature).unwrap();
            }
            assert!(signatures.next().is_none());
            Ok(result)
        }
    }

    async fn seed_endpoint(
        pool: &PgPool,
        deployment: &DeploymentId,
        provider: &SoftwareCustodyProvider,
    ) -> Uuid {
        let project = project(pool).await;
        let application = Uuid::new_v4();
        let endpoint = Uuid::new_v4();
        let event = Uuid::parse_str(EVENT_ID).unwrap();
        let binding = SecretBinding {
            project: Some(project),
            id: endpoint,
            generation: 2,
            owner: "webhook-endpoint",
            purpose: "webhook-secret",
        };
        let current = provider
            .seal(SealSecretRequest {
                context: binding
                    .context(deployment, "test-custody".into(), 1)
                    .unwrap(),
                plaintext: SecretPlaintext::new(URL_SAFE_NO_PAD.encode(NEW).into_bytes()).unwrap(),
            })
            .await
            .unwrap()
            .envelope
            .into_zeroizing();
        let previous = provider
            .seal(SealSecretRequest {
                context: SecretBinding {
                    generation: 1,
                    ..binding
                }
                .context(deployment, "test-custody".into(), 1)
                .unwrap(),
                plaintext: SecretPlaintext::new(URL_SAFE_NO_PAD.encode(OLD).into_bytes()).unwrap(),
            })
            .await
            .unwrap()
            .envelope
            .into_zeroizing();
        sqlx::query(
            "INSERT INTO applications (project_id,id,public_id,name) VALUES ($1,$2,'app','app')",
        )
        .bind(project)
        .bind(application)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO webhook_endpoints (project_id,id,application_id,url,event_types,status,secret_generation,secret_envelope,secret_provider_id,secret_format_version,previous_secret_envelope,previous_secret_provider_id,previous_secret_format_version,previous_secret_expires_at)
            VALUES ($1,$2,$3,'https://webhook.test/events','{user.projection.created}','active',2,$4,'test-custody',1,$5,'test-custody',1,now()+interval '1 hour')")
            .bind(project).bind(endpoint).bind(application).bind(current.as_slice()).bind(previous.as_slice()).execute(pool).await.unwrap();
        sqlx::query(
            "INSERT INTO webhook_events (project_id,id,application_id,event_type,payload)
            VALUES ($1,$2,$3,'user.projection.created',jsonb_build_object('event_id',$2::text))",
        )
        .bind(project)
        .bind(event)
        .bind(application)
        .execute(pool)
        .await
        .unwrap();
        let delivery = Uuid::new_v4();
        sqlx::query("INSERT INTO webhook_deliveries (project_id,id,application_id,endpoint_id,event_id) VALUES ($1,$2,$3,$4,$5)")
            .bind(project).bind(delivery).bind(application).bind(endpoint).bind(event).execute(pool).await.unwrap();
        delivery
    }

    #[tokio::test]
    async fn webhook_delivers_dual_signature_retries_then_permanently_fails() {
        let Some((_container, pool)) = postgres().await else {
            return;
        };
        let provider_id = ProviderId::new("test-custody").unwrap();
        let ring =
            VersionedKeyRing::parse("custody", &format!("1:{}", URL_SAFE_NO_PAD.encode([9; 32])))
                .unwrap();
        let provider = Arc::new(SoftwareCustodyProvider::new(
            provider_id.clone(),
            ring.clone(),
        ));
        let deployment = DeploymentId::new("test-deployment").unwrap();
        let mut registration = ProviderRegistrations::new();
        registration
            .register_secret_opener(provider_id, provider.clone())
            .unwrap();
        let delivery = seed_endpoint(&pool, &deployment, &provider).await;
        let receiver = Receiver(Mutex::new(VecDeque::from([
            (true, WebhookOutcome::Transient(Some(429))),
            (false, WebhookOutcome::Permanent(Some(410))),
        ])));
        let first = outbox::claim_webhook(&pool).await.unwrap().unwrap();
        assert_eq!(first.id, delivery);
        deliver(
            &pool,
            &first,
            &ring,
            &registration,
            &deployment,
            &receiver,
            &Metrics::default(),
        )
        .await
        .unwrap();
        let state: (String, i32, i16, bool) = sqlx::query_as("SELECT status, attempts, last_http_status, next_attempt_at > now() FROM webhook_deliveries WHERE id = $1")
            .bind(delivery).fetch_one(&pool).await.unwrap();
        assert_eq!(state, ("pending".into(), 1, 429, true));
        assert!(outbox::claim_webhook(&pool).await.unwrap().is_none());
        sqlx::query(
            "UPDATE webhook_endpoints SET previous_secret_expires_at = now() - interval '1 second'",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("UPDATE webhook_deliveries SET next_attempt_at = now() WHERE id = $1")
            .bind(delivery)
            .execute(&pool)
            .await
            .unwrap();
        let second = outbox::claim_webhook(&pool).await.unwrap().unwrap();
        assert!(
            !outbox::finish_webhook(&pool, &first, WebhookFinish::Delivered(200, 1))
                .await
                .unwrap()
        );
        deliver(
            &pool,
            &second,
            &ring,
            &registration,
            &deployment,
            &receiver,
            &Metrics::default(),
        )
        .await
        .unwrap();
        let state: (String, i32, i16, Option<Uuid>) = sqlx::query_as("SELECT status, attempts, last_http_status, lease_token FROM webhook_deliveries WHERE id = $1")
            .bind(delivery).fetch_one(&pool).await.unwrap();
        assert_eq!(state, ("failed".into(), 2, 410, None));
        assert!(receiver.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn draft_endpoint_accepts_test_event_without_subscription() {
        let Some((_container, pool)) = postgres().await else {
            return;
        };
        let provider_id = ProviderId::new("test-custody").unwrap();
        let ring =
            VersionedKeyRing::parse("custody", &format!("1:{}", URL_SAFE_NO_PAD.encode([9; 32])))
                .unwrap();
        let provider = Arc::new(SoftwareCustodyProvider::new(
            provider_id.clone(),
            ring.clone(),
        ));
        let deployment = DeploymentId::new("test-deployment").unwrap();
        let mut registration = ProviderRegistrations::new();
        registration
            .register_secret_opener(provider_id, provider.clone())
            .unwrap();
        seed_endpoint(&pool, &deployment, &provider).await;
        sqlx::raw_sql("UPDATE webhook_endpoints SET status = 'draft'; UPDATE webhook_events SET event_type = 'webhook.test'")
            .execute(&pool).await.unwrap();
        let claim = outbox::claim_webhook(&pool).await.unwrap().unwrap();
        let receiver = Receiver(Mutex::new(VecDeque::from([(
            true,
            WebhookOutcome::Delivered(202),
        )])));
        deliver(
            &pool,
            &claim,
            &ring,
            &registration,
            &deployment,
            &receiver,
            &Metrics::default(),
        )
        .await
        .unwrap();
        let tested: bool =
            sqlx::query_scalar("SELECT last_test_at IS NOT NULL FROM webhook_endpoints")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(tested);
        assert!(receiver.0.lock().unwrap().is_empty());
    }

    #[test]
    fn webhook_secret_rejects_invalid_encoding_and_key_length() {
        let canonical = URL_SAFE_NO_PAD.encode([0; 32]);
        for encoded in [
            format!("!{}", &canonical[1..]),
            format!("{canonical}="),
            format!("{}B", &canonical[..42]), // Nonzero unused bits.
            URL_SAFE_NO_PAD.encode([0; 31]),
            URL_SAFE_NO_PAD.encode([0; 33]),
        ] {
            let error = decode_webhook_secret(encoded.as_bytes()).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Invalid);
        }
    }

    #[test]
    fn webhook_signature_uses_exact_bytes_and_overlap_boundary() {
        let event = Uuid::parse_str(EVENT_ID).unwrap();
        let instant = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let headers = signed_headers(event, instant, b"{\"x\":1}", b"key", Some((OLD, instant)));
        assert_eq!(
            headers["owlauth-webhook-signature"],
            "v1=DAkVzTIoOl2_9ROLWvL6waRchPq69xGgBCR01WQKA_U"
        );
    }
}
