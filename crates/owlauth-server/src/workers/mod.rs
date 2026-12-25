mod engine;

pub(crate) use engine::{
    ControlQueues, DEFAULT_MAX_ITEMS, DrainService, ManualDrain, RuntimeQueues, WorkerWake,
};

#[cfg(test)]
pub(crate) mod tests {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use async_trait::async_trait;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use owlauth_key_provider::DeploymentId;
    use sqlx::PgPool;
    use tokio::{
        sync::{Notify, watch},
        time::timeout,
    };
    use uuid::Uuid;

    use super::*;
    use crate::{
        ProviderRegistrations,
        config::WorkerMode,
        crypto::VersionedKeyRing,
        db::{
            auth,
            outbox::tests::{mail_job, postgres, project, smtp},
        },
        error::AppError,
        providers::{
            MailOutcome, MailTransport, SmtpTarget,
            egress::{EgressGuard, EgressPolicy},
            webhook_http::WebhookHttpTransport,
        },
    };

    #[derive(Default)]
    struct Relay {
        slow_entered: Notify,
        release_slow: Notify,
        retry: AtomicBool,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl MailTransport for Relay {
        async fn send(
            &self,
            target: SmtpTarget,
            message: lettre::Message,
            _: &EgressPolicy,
        ) -> Result<MailOutcome, AppError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            assert!(
                String::from_utf8(message.formatted())
                    .unwrap()
                    .contains("Message-ID: <stable@owlauth.test>")
            );
            if target.recipient == "slow@example.com" {
                self.slow_entered.notify_one();
                self.release_slow.notified().await;
            }
            if target.recipient == "retry@example.com" && self.retry.swap(false, Ordering::Relaxed)
            {
                Ok(MailOutcome::PreDataTransient)
            } else {
                Ok(MailOutcome::Sent)
            }
        }
    }

    pub(crate) async fn enqueue(
        pool: &PgPool,
        keys: &VersionedKeyRing,
        project: Uuid,
        relay: Uuid,
        recipient: &str,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let ciphertext = mail_payload(keys, project, id, recipient);
        mail_job(pool, project, relay, id, &ciphertext).await;
        id
    }

    fn mail_payload(keys: &VersionedKeyRing, project: Uuid, id: Uuid, recipient: &str) -> Vec<u8> {
        let plaintext = serde_json::to_vec(&serde_json::json!({"recipient": recipient, "message_id": "<stable@owlauth.test>", "subject": "Verification", "text_body": "proof"})).unwrap();
        keys.seal(
            b"mail-job-payload",
            &[project.as_bytes(), id.as_bytes()],
            &plaintext,
        )
        .unwrap()
    }

    async fn status(pool: &PgPool, job: Uuid) -> String {
        sqlx::query_scalar("SELECT status FROM mail_jobs WHERE id = $1")
            .bind(job)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    fn mail_drain(
        pool: &PgPool,
        transport: Arc<Relay>,
        metrics: crate::telemetry::Metrics,
    ) -> (DrainService, VersionedKeyRing) {
        let keys =
            VersionedKeyRing::parse("runtime", &format!("1:{}", URL_SAFE_NO_PAD.encode([3; 32])))
                .unwrap();
        let drain = DrainService::new(
            Some(RuntimeQueues {
                pool: pool.clone(),
                keys: keys.clone(),
                registrations: Arc::new(ProviderRegistrations::new()),
                deployment: DeploymentId::new("test").unwrap(),
                mail: transport,
                webhook: Arc::new(WebhookHttpTransport::new(
                    EgressGuard::new(Duration::from_secs(1), None, false).unwrap(),
                )),
            }),
            None,
            metrics,
        );
        (drain, keys)
    }

    async fn wait_until_sent(pool: &PgPool, job: Uuid) {
        while status(pool, job).await != "sent" {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test]
    async fn on_demand_mail_waits_for_local_wake_and_drains_in_flight_on_shutdown() {
        let Some((_container, pool)) = postgres().await else {
            return;
        };
        let slow = project(&pool).await;
        let fast = project(&pool).await;
        let slow_smtp = smtp(&pool, slow).await;
        let fast_smtp = smtp(&pool, fast).await;
        let transport = Arc::new(Relay::default());
        let (drain, keys) = mail_drain(
            &pool,
            transport.clone(),
            crate::telemetry::Metrics::default(),
        );
        let (shutdown, receiver) = watch::channel(false);
        let slow_job = enqueue(&pool, &keys, slow, slow_smtp, "slow@example.com").await;
        let wake = drain.wake();
        let runners = drain.spawn(WorkerMode::OnDemand, Duration::from_secs(1), &receiver);
        assert!(
            timeout(
                Duration::from_millis(300),
                transport.slow_entered.notified()
            )
            .await
            .is_err()
        );
        assert_eq!(status(&pool, slow_job).await, "pending");
        wake.mail();
        timeout(Duration::from_secs(3), transport.slow_entered.notified())
            .await
            .unwrap();
        let fast_job = enqueue(&pool, &keys, fast, fast_smtp, "fast@example.com").await;
        wake.mail();
        timeout(Duration::from_secs(1), wait_until_sent(&pool, fast_job))
            .await
            .expect("an unrelated job must finish while the first remains blocked");
        // Passing the operator batch limit must not make the slow item a barrier for
        // otherwise available delivery slots in the background worker.
        let mut last = fast_job;
        for _ in 0..DEFAULT_MAX_ITEMS {
            last = enqueue(&pool, &keys, fast, fast_smtp, "fast@example.com").await;
        }
        wake.mail();
        timeout(Duration::from_secs(8), wait_until_sent(&pool, last))
            .await
            .unwrap();
        assert_eq!(status(&pool, slow_job).await, "sending");
        shutdown.send(true).unwrap();
        assert!(!runners[0].is_finished());
        transport.release_slow.notify_one();
        for runner in runners {
            timeout(Duration::from_secs(2), runner)
                .await
                .unwrap()
                .unwrap();
        }
        assert_eq!(status(&pool, slow_job).await, "sent");
    }

    #[tokio::test]
    async fn on_demand_retries_a_manual_drain_job_while_another_delivery_is_in_flight() {
        let Some((_container, pool)) = postgres().await else {
            return;
        };
        let project_id = project(&pool).await;
        let smtp_id = smtp(&pool, project_id).await;
        let transport = Arc::new(Relay {
            retry: AtomicBool::new(true),
            ..Relay::default()
        });
        let capture = crate::telemetry::tests::Capture::start().await;
        let (drain, keys) = mail_drain(&pool, transport.clone(), capture.metrics());
        let (shutdown, receiver) = watch::channel(false);
        let runners = drain.spawn(WorkerMode::OnDemand, Duration::from_mins(1), &receiver);
        let retry_job = enqueue(&pool, &keys, project_id, smtp_id, "retry@example.com").await;
        let report = drain
            .drain_once(1, super::ManualDrain::Control)
            .await
            .unwrap();
        assert_eq!(report.mail_processed, 1);
        assert!(report.next_due_at.is_some());
        assert_eq!(status(&pool, retry_job).await, "pending");

        let slow_job = enqueue(&pool, &keys, project_id, smtp_id, "slow@example.com").await;
        drain.wake().mail();
        timeout(Duration::from_secs(2), transport.slow_entered.notified())
            .await
            .unwrap();
        timeout(Duration::from_secs(8), wait_until_sent(&pool, retry_job))
            .await
            .unwrap();
        assert_eq!(status(&pool, slow_job).await, "sending");
        shutdown.send(true).unwrap();
        transport.release_slow.notify_one();
        for runner in runners {
            timeout(Duration::from_secs(2), runner)
                .await
                .unwrap()
                .unwrap();
        }
        let snapshot = capture.finish().await;
        assert_eq!(
            snapshot.value(
                "owlauth_delivery_attempts_total",
                &[("channel", "mail"), ("outcome", "retry")]
            ),
            Some(1.0)
        );
        assert_eq!(
            snapshot.value(
                "owlauth_delivery_attempts_total",
                &[("channel", "mail"), ("outcome", "delivered")]
            ),
            Some(2.0)
        );
        assert_eq!(
            snapshot.value(
                "owlauth_delivery_duration_seconds_count",
                &[("channel", "mail")]
            ),
            Some(3.0)
        );
        assert_eq!(
            snapshot.value("owlauth_worker_items_processed_total", &[("queue", "mail")]),
            Some(3.0)
        );
        assert_eq!(
            snapshot.value(
                "owlauth_worker_drain_runs_total",
                &[("trigger", "manual_control"), ("outcome", "success")]
            ),
            Some(1.0)
        );
        assert!(
            snapshot
                .value(
                    "owlauth_worker_drain_runs_total",
                    &[("trigger", "background"), ("outcome", "success")]
                )
                .is_some()
        );
        assert!(!snapshot.has_label_fragment("@example.com"));
    }

    async fn mail_interaction(pool: &PgPool, project_id: Uuid) -> Uuid {
        let interaction = Uuid::new_v4();
        sqlx::query(
            "WITH app AS (
                 INSERT INTO applications (project_id,id,public_id,name)
                 VALUES ($1,gen_random_uuid(),'app','App') RETURNING id
             ) INSERT INTO auth_interactions (project_id,id,application_id,redirect_uri,client_state,
                 pkce_challenge,project_revision,application_revision,bootstrap_digest,
                 bootstrap_digest_version,expires_at)
             SELECT $1,$2,id,'https://app.example/callback','',decode(repeat('01',32),'hex'),
                 1,1,decode(repeat('02',32),'hex'),1,now()+interval '10 minutes' FROM app",
        )
        .bind(project_id)
        .bind(interaction)
        .execute(pool)
        .await
        .unwrap();
        interaction
    }

    async fn queue_otp(
        pool: &PgPool,
        keys: &VersionedKeyRing,
        project_id: Uuid,
        interaction: Uuid,
        relay: &auth::Smtp,
    ) -> (Uuid, Uuid) {
        let mut tx = pool.begin().await.unwrap();
        // Advance the resend cooldown without waiting in real time.
        sqlx::query("UPDATE email_challenges SET created_at = now() - interval '31 seconds' WHERE project_id = $1 AND interaction_id = $2")
            .bind(project_id).bind(interaction).execute(&mut *tx).await.unwrap();
        let id = Uuid::new_v4();
        let job_id = Uuid::new_v4();
        auth::insert_email(
            &mut tx,
            project_id,
            relay,
            auth::NewEmail {
                target: auth::Target::Login(interaction),
                id,
                method: "otp",
                lang: owlauth_types::presentation::HostedLocale::En,
                envelope: vec![1],
                proof: crate::db::sessions::Digest {
                    value: [3; 32],
                    version: 1,
                },
                expires: time::OffsetDateTime::now_utc() + time::Duration::minutes(5),
                job_id,
                message: mail_payload(keys, project_id, job_id, "retry@example.com"),
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        (id, job_id)
    }

    #[tokio::test]
    async fn drain_cancels_invalid_email_challenges_without_contacting_smtp() {
        let Some((_container, pool)) = postgres().await else {
            return;
        };
        let project_id = project(&pool).await;
        let relay = auth::Smtp {
            id: smtp(&pool, project_id).await,
            security_revision: 1,
        };
        let interaction = mail_interaction(&pool, project_id).await;
        let transport = Arc::new(Relay {
            retry: AtomicBool::new(true),
            ..Relay::default()
        });
        let (drain, keys) = mail_drain(
            &pool,
            transport.clone(),
            crate::telemetry::Metrics::default(),
        );
        let queue_email = || queue_otp(&pool, &keys, project_id, interaction, &relay);
        let (_, original) = queue_email().await;
        assert_eq!(
            drain
                .drain_once(1, ManualDrain::Control)
                .await
                .unwrap()
                .mail_processed,
            1
        );
        assert_eq!(status(&pool, original).await, "pending");
        assert_eq!(transport.calls.load(Ordering::Relaxed), 1);

        let (_, replacement) = queue_email().await;
        sqlx::query(
            "UPDATE mail_jobs SET next_attempt_at = now() WHERE project_id = $1 AND id = $2",
        )
        .bind(project_id)
        .bind(original)
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            drain
                .drain_once(2, ManualDrain::Control)
                .await
                .unwrap()
                .mail_processed,
            2
        );
        assert_eq!(status(&pool, replacement).await, "sent");
        assert_eq!(transport.calls.load(Ordering::Relaxed), 2);
        let mut cancelled = vec![original];

        for invalidation in ["consumed", "exhausted", "expired"] {
            let (challenge, job) = queue_email().await;
            let mut tx = pool.begin().await.unwrap();
            match invalidation {
                "consumed" => auth::finish_email(&mut tx, project_id, challenge, true)
                    .await
                    .unwrap(),
                "exhausted" => {
                    for _ in 0..5 {
                        auth::finish_email(&mut tx, project_id, challenge, false)
                            .await
                            .unwrap();
                    }
                }
                _ => {
                    sqlx::query("UPDATE email_challenges SET expires_at = now() WHERE project_id = $1 AND id = $2")
                        .bind(project_id).bind(challenge).execute(&mut *tx).await.unwrap();
                }
            }
            tx.commit().await.unwrap();
            assert_eq!(
                drain
                    .drain_once(1, ManualDrain::Control)
                    .await
                    .unwrap()
                    .mail_processed,
                1
            );
            cancelled.push(job);
        }
        assert_eq!(transport.calls.load(Ordering::Relaxed), 2);
        let cleared: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM mail_jobs WHERE project_id = $1 AND id = ANY($2)
             AND status = 'cancelled' AND payload_envelope IS NULL AND lease_token IS NULL",
        )
        .bind(project_id)
        .bind(&cancelled)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(cleared, 4);
    }

    #[tokio::test]
    async fn canceled_manual_drain_finishes_claimed_delivery_without_claiming_more() {
        let Some((_container, pool)) = postgres().await else {
            return;
        };
        let project_id = project(&pool).await;
        let smtp_id = smtp(&pool, project_id).await;
        let transport = Arc::new(Relay::default());
        let (drain, keys) = mail_drain(
            &pool,
            transport.clone(),
            crate::telemetry::Metrics::default(),
        );
        let claimed = enqueue(&pool, &keys, project_id, smtp_id, "slow@example.com").await;
        let caller = tokio::spawn({
            let drain = drain.clone();
            async move { drain.drain_once(10, super::ManualDrain::Control).await }
        });
        timeout(Duration::from_secs(2), transport.slow_entered.notified())
            .await
            .unwrap();
        assert_eq!(status(&pool, claimed).await, "sending");
        assert!(
            matches!(drain.drain_once(1, super::ManualDrain::Control).await, Err(error) if error.kind() == crate::error::ErrorKind::Unavailable)
        );
        caller.abort();
        assert!(matches!(caller.await, Err(error) if error.is_cancelled()));
        let pending = enqueue(&pool, &keys, project_id, smtp_id, "fast@example.com").await;
        transport.release_slow.notify_one();
        timeout(Duration::from_secs(2), drain.wait_for_manual_drain())
            .await
            .unwrap();
        assert_eq!(status(&pool, claimed).await, "sent");
        assert_eq!(status(&pool, pending).await, "pending");
    }
}
