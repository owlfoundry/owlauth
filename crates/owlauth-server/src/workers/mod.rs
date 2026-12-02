use std::{sync::Arc, time::Duration};

use owlauth_key_provider::DeploymentId;
use sqlx::PgPool;
use tokio::{
    sync::{Semaphore, watch},
    task::{JoinHandle, JoinSet},
    time::{MissedTickBehavior, interval},
};

use crate::{
    ProviderRegistrations,
    crypto::VersionedKeyRing,
    db::outbox::{self, Claim},
    error::AppError,
    providers::{egress::EgressGuard, smtp::SmtpTransport, webhook_http::WebhookHttpTransport},
    service::{mail, webhooks},
};

const MAIL_CONCURRENCY: usize = 8;
const WEBHOOK_CONCURRENCY: usize = 16;
const POLL: Duration = Duration::from_millis(200);

pub(crate) struct WorkerConfig {
    pub runtime: Option<PgPool>,
    pub control: Option<PgPool>,
    pub deployment: DeploymentId,
    pub runtime_root_keys: VersionedKeyRing,
    pub registrations: Arc<ProviderRegistrations>,
    pub egress: EgressGuard,
    pub egress_timeout: Duration,
}

/// Starts only the workers whose serving roles are present. Join the returned tasks after shutdown.
pub(crate) fn spawn(config: WorkerConfig, shutdown: watch::Receiver<bool>) -> Vec<JoinHandle<()>> {
    let WorkerConfig {
        runtime,
        control,
        deployment,
        runtime_root_keys,
        registrations,
        egress,
        egress_timeout,
    } = config;
    let mut workers = Vec::new();
    if let Some(runtime) = runtime {
        let smtp = SmtpTransport::new(egress.clone(), egress_timeout);
        let pool = runtime.clone();
        let keys = Arc::new(runtime_root_keys);
        let mail_keys = keys.clone();
        let registry = registrations.clone();
        let deployment_id = deployment.clone();
        workers.push(tokio::spawn(run_queue(
            runtime.clone(), MAIL_CONCURRENCY, shutdown.clone(), outbox::claim_mail,
            move |claim| {
                let (pool, keys, registry, deployment, smtp) = (pool.clone(), mail_keys.clone(), registry.clone(), deployment_id.clone(), smtp.clone());
                async move { mail::deliver(&pool, &claim, &keys, &registry, &deployment, &smtp).await }
            },
        )));
        let http = WebhookHttpTransport::new(egress);
        let pool = runtime.clone();
        let registry = registrations.clone();
        let deployment_id = deployment.clone();
        workers.push(tokio::spawn(run_queue(
            runtime,
            WEBHOOK_CONCURRENCY,
            shutdown.clone(),
            outbox::claim_webhook,
            move |claim| {
                let (pool, keys, registry, deployment, http) = (
                    pool.clone(),
                    keys.clone(),
                    registry.clone(),
                    deployment_id.clone(),
                    http.clone(),
                );
                async move {
                    webhooks::deliver(&pool, &claim, &keys, &registry, &deployment, &http).await
                }
            },
        )));
    }
    if let Some(control) = control {
        workers.push(tokio::spawn(run_control(
            control,
            registrations,
            deployment,
            shutdown,
        )));
    }
    workers
}

async fn run_queue<ClaimFn, DeliverFn, Delivery>(
    pool: PgPool,
    concurrency: usize,
    mut shutdown: watch::Receiver<bool>,
    claim_next: ClaimFn,
    deliver: DeliverFn,
) where
    ClaimFn: for<'a> AsyncFn(&'a PgPool) -> Result<Option<Claim>, AppError>,
    DeliverFn: Fn(Claim) -> Delivery,
    Delivery: Future<Output = Result<(), AppError>> + Send + 'static,
{
    let permits = Arc::new(Semaphore::new(concurrency));
    let mut deliveries = JoinSet::new();
    let mut ticker = interval(POLL);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    while !*shutdown.borrow() {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() { break; }
                continue;
            }
            result = deliveries.join_next(), if !deliveries.is_empty() => report_delivery(result),
            _ = ticker.tick() => (),
        }
        while !*shutdown.borrow() {
            let Ok(permit) = permits.clone().try_acquire_owned() else {
                break;
            };
            match claim_next(&pool).await {
                Ok(Some(claim)) => {
                    let delivery = deliver(claim);
                    deliveries.spawn(async move {
                        let _permit = permit;
                        delivery.await
                    });
                }
                Ok(None) => break,
                Err(error) => {
                    error.log();
                    break;
                }
            }
        }
    }
    while let Some(result) = deliveries.join_next().await {
        report_delivery(Some(result));
    }
}

fn report_delivery(result: Option<Result<Result<(), AppError>, tokio::task::JoinError>>) {
    match result {
        Some(Ok(Err(error))) => error.log(),
        Some(Err(_)) => tracing::error!("outbox delivery task terminated"),
        _ => (),
    }
}

async fn run_control(
    pool: PgPool,
    registrations: Arc<ProviderRegistrations>,
    deployment: DeploymentId,
    shutdown: watch::Receiver<bool>,
) {
    let signing_pool = pool.clone();
    let signing_providers = registrations.clone();
    tokio::join!(
        run_maintenance(shutdown.clone(), move || {
            let (pool, providers, deployment) = (
                signing_pool.clone(),
                signing_providers.clone(),
                deployment.clone(),
            );
            async move {
                outbox::reconcile_signing_key_operations(&pool, &providers, &deployment)
                    .await
                    .map(|_| ())
            }
        }),
        run_maintenance(shutdown, move || {
            let (pool, providers) = (pool.clone(), registrations.clone());
            async move { outbox::finalize_deleting_projects(&pool, &providers).await }
        }),
    );
}

async fn run_maintenance<Tick>(mut shutdown: watch::Receiver<bool>, tick: impl Fn() -> Tick)
where
    Tick: Future<Output = Result<(), AppError>> + Send,
{
    let mut ticker = interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    while !*shutdown.borrow() {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() { break; }
            }
            _ = ticker.tick() => {
                if let Err(error) = tick().await { error.log(); }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use tokio::{sync::Notify, time::timeout};
    use uuid::Uuid;

    use super::*;
    use crate::{
        db::outbox::tests::{mail_job, postgres, project, smtp},
        providers::{MailOutcome, MailTransport, SmtpTarget, egress::EgressPolicy},
    };

    #[derive(Default)]
    struct Relay {
        slow_entered: Notify,
        release_slow: Notify,
    }

    #[async_trait]
    impl MailTransport for Relay {
        async fn send(
            &self,
            target: SmtpTarget,
            message: lettre::Message,
            _: &EgressPolicy,
        ) -> Result<MailOutcome, AppError> {
            assert!(
                String::from_utf8(message.formatted())
                    .unwrap()
                    .contains("Message-ID: <stable@owlauth.test>")
            );
            if target.recipient == "slow@example.com" {
                self.slow_entered.notify_one();
                self.release_slow.notified().await;
            }
            Ok(MailOutcome::Sent)
        }
    }

    async fn enqueue(
        pool: &PgPool,
        keys: &VersionedKeyRing,
        project: Uuid,
        relay: Uuid,
        recipient: &str,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let plaintext = serde_json::to_vec(&serde_json::json!({"recipient": recipient, "message_id": "<stable@owlauth.test>", "subject": "Verification", "text_body": "proof"})).unwrap();
        let ciphertext = keys
            .seal(
                b"mail-job-payload",
                &[project.as_bytes(), id.as_bytes()],
                &plaintext,
            )
            .unwrap();
        mail_job(pool, project, relay, id, &ciphertext).await;
        id
    }

    async fn status(pool: &PgPool, job: Uuid) -> String {
        sqlx::query_scalar("SELECT status FROM mail_jobs WHERE id = $1")
            .bind(job)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn blocked_project_does_not_block_another_and_shutdown_drains() {
        let Some((_container, pool)) = postgres().await else {
            return;
        };
        let slow = project(&pool).await;
        let fast = project(&pool).await;
        let slow_smtp = smtp(&pool, slow).await;
        let fast_smtp = smtp(&pool, fast).await;
        let keys = Arc::new(
            VersionedKeyRing::parse("runtime", &format!("1:{}", URL_SAFE_NO_PAD.encode([3; 32])))
                .unwrap(),
        );
        let transport = Arc::new(Relay::default());
        let (shutdown, receiver) = watch::channel(false);
        let slow_job = enqueue(&pool, &keys, slow, slow_smtp, "slow@example.com").await;
        let runner = tokio::spawn(run_queue(pool.clone(), 2, receiver, outbox::claim_mail, {
            let (pool, transport, keys) = (pool.clone(), transport.clone(), keys.clone());
            move |claim| {
                let (pool, transport, keys) = (pool.clone(), transport.clone(), keys.clone());
                async move {
                    mail::deliver(
                        &pool,
                        &claim,
                        &keys,
                        &ProviderRegistrations::new(),
                        &DeploymentId::new("test").unwrap(),
                        transport.as_ref(),
                    )
                    .await
                }
            }
        }));
        timeout(Duration::from_secs(3), transport.slow_entered.notified())
            .await
            .unwrap();
        let fast_job = enqueue(&pool, &keys, fast, fast_smtp, "fast@example.com").await;
        timeout(Duration::from_secs(1), async {
            while status(&pool, fast_job).await != "sent" {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("an unrelated job must finish while the first remains blocked");
        assert_eq!(status(&pool, slow_job).await, "sending");
        shutdown.send(true).unwrap();
        assert!(!runner.is_finished());
        transport.release_slow.notify_one();
        timeout(Duration::from_secs(2), runner)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status(&pool, slow_job).await, "sent");
    }
}
