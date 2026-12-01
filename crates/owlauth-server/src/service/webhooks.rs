use std::{fmt::Write, time::Duration};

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
    db::outbox::{self, Claim, WebhookData, WebhookFinish},
    error::{AppError, ErrorKind},
    providers::{WebhookOutcome, WebhookTransport},
};

const MAX_ATTEMPTS: i32 = 8;
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(75);

pub(crate) async fn deliver(
    pool: &PgPool,
    claim: &Claim,
    registrations: &ProviderRegistrations,
    deployment: &DeploymentId,
    transport: &dyn WebhookTransport,
) -> Result<(), AppError> {
    let Some(data) = outbox::webhook_data(pool, claim).await? else {
        outbox::finish_webhook(pool, claim, WebhookFinish::Cancelled).await?;
        return Ok(());
    };
    let finish = if claim.attempts > MAX_ATTEMPTS {
        WebhookFinish::Failed(None)
    } else {
        let revision = data.security_revision;
        match send(pool, claim, data, registrations, deployment, transport).await {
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
    outbox::finish_webhook(pool, claim, finish).await?;
    Ok(())
}

async fn send(
    pool: &PgPool,
    claim: &Claim,
    mut data: WebhookData,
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
    let active = open_webhook_secret(
        registrations,
        deployment,
        &binding,
        std::mem::take(&mut data.secret_envelope),
    )
    .await?;
    let previous = match (
        data.previous_secret_envelope.take(),
        data.previous_secret_expires_at,
    ) {
        (Some(envelope), Some(expires)) if expires > OffsetDateTime::now_utc() => {
            let binding = SecretBinding {
                generation: binding.generation - 1,
                ..binding
            };
            Some((
                open_webhook_secret(registrations, deployment, &binding, envelope).await?,
                expires,
            ))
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
    let timestamp = OffsetDateTime::now_utc();
    let headers = signed_headers(
        data.event_id,
        timestamp,
        data.body.as_bytes(),
        &active,
        previous
            .as_ref()
            .map(|(secret, expires)| (secret.as_slice(), *expires)),
    );
    let policy = current.egress.policy()?;
    tokio::time::timeout(
        DELIVERY_TIMEOUT,
        transport.deliver(target, headers, data.body.into_bytes(), &policy),
    )
    .await
    .unwrap_or(Ok(WebhookOutcome::Ambiguous))
    .map(Some)
}

async fn open_webhook_secret(
    registrations: &ProviderRegistrations,
    deployment: &DeploymentId,
    binding: &SecretBinding,
    envelope: Vec<u8>,
) -> Result<Zeroizing<Vec<u8>>, AppError> {
    let context = binding.context(deployment, "software".to_owned(), 1)?;
    open_secret(registrations, context, envelope).await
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
    let mut signature = digest(active, &seconds, body);
    if let Some((secret, _)) = previous.filter(|(_, expires)| *expires > timestamp) {
        signature.push(',');
        signature.push_str(&digest(secret, &seconds, body));
    }
    let mut headers = HeaderMap::new();
    headers.insert(
        "owlauth-webhook-id",
        HeaderValue::from_str(&event.to_string()).expect("UUID is ASCII"),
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

fn digest(secret: &[u8], seconds: &str, body: &[u8]) -> String {
    let mut hmac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts any key length");
    hmac.update(seconds.as_bytes());
    hmac.update(b".");
    hmac.update(body);
    let mut output = String::with_capacity(67);
    output.push_str("v1=");
    for byte in hmac.finalize().into_bytes() {
        write!(output, "{byte:02x}").expect("format into string");
    }
    output
}

#[cfg(test)]
mod tests {
    use std::{
        collections::VecDeque,
        sync::{Arc, Mutex},
    };

    use async_trait::async_trait;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use owlauth_key_provider::{
        ConfigurationSecretSealer, ProviderId, SealSecretRequest, SecretPlaintext,
    };

    use super::*;
    use crate::{
        crypto::{SoftwareCustodyProvider, VersionedKeyRing},
        db::outbox::tests::{postgres, project},
        providers::egress::EgressPolicy,
    };

    const EVENT_ID: &str = "11111111-1111-4111-8111-111111111111";
    const NEW: &[u8] = b"new secret";
    const OLD: &[u8] = b"old secret";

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
            let expected = if dual {
                format!(
                    "{},{}",
                    digest(NEW, timestamp, &body),
                    digest(OLD, timestamp, &body)
                )
            } else {
                digest(NEW, timestamp, &body)
            };
            assert_eq!(headers["owlauth-webhook-signature"], expected);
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
                context: binding.context(deployment, "software".into(), 1).unwrap(),
                plaintext: SecretPlaintext::new(NEW.to_vec()).unwrap(),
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
                .context(deployment, "software".into(), 1)
                .unwrap(),
                plaintext: SecretPlaintext::new(OLD.to_vec()).unwrap(),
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
        sqlx::query("INSERT INTO webhook_endpoints (project_id,id,application_id,url,event_types,status,secret_generation,secret_envelope,previous_secret_envelope,previous_secret_expires_at)
            VALUES ($1,$2,$3,'https://webhook.test/events','{user.projection.created}','active',2,$4,$5,now()+interval '1 hour')")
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
        let provider_id = ProviderId::new("software").unwrap();
        let ring =
            VersionedKeyRing::parse("custody", &format!("1:{}", URL_SAFE_NO_PAD.encode([9; 32])))
                .unwrap();
        let provider = Arc::new(SoftwareCustodyProvider::new(provider_id.clone(), ring));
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
        deliver(&pool, &first, &registration, &deployment, &receiver)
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
        deliver(&pool, &second, &registration, &deployment, &receiver)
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
        let provider_id = ProviderId::new("software").unwrap();
        let ring =
            VersionedKeyRing::parse("custody", &format!("1:{}", URL_SAFE_NO_PAD.encode([9; 32])))
                .unwrap();
        let provider = Arc::new(SoftwareCustodyProvider::new(provider_id.clone(), ring));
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
        deliver(&pool, &claim, &registration, &deployment, &receiver)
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
    fn webhook_signature_uses_exact_bytes_and_overlap_boundary() {
        let event = Uuid::parse_str(EVENT_ID).unwrap();
        let instant = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let headers = signed_headers(event, instant, b"{\"x\":1}", b"key", Some((OLD, instant)));
        assert_eq!(
            headers["owlauth-webhook-signature"],
            "v1=a7e636377d31c44fc6722f0ee9b12b3dd88ae57cfe96af903538bc48009f2b21"
        );
    }
}
