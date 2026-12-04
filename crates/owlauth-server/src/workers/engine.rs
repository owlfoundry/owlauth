use std::{sync::Arc, time::Duration};

use owlauth_key_provider::{DeploymentId, SigningProvisioningSemantics};
use owlauth_types::control::MaintenanceDrainReport;
use sqlx::PgPool;
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};
use tokio::{
    sync::{Mutex, Notify, Semaphore, watch},
    task::{JoinHandle, JoinSet},
    time::{Instant, sleep_until},
};

use crate::{
    ProviderRegistrations,
    config::WorkerMode,
    crypto::VersionedKeyRing,
    db::outbox::{self, Claim},
    error::{AppError, ErrorKind},
    providers::{MailTransport, WebhookTransport},
    service::{mail, webhooks},
    telemetry::Metrics,
};

const MAIL_CONCURRENCY: usize = 8;
const WEBHOOK_CONCURRENCY: usize = 16;
const CONTENTION_DELAY: Duration = Duration::from_secs(1);
pub(crate) const DEFAULT_MAX_ITEMS: u32 = 100;

#[derive(Clone, Default)]
pub(crate) struct WorkerWake {
    mail: Arc<Notify>,
    webhook: Arc<Notify>,
    signing_keys: Arc<Notify>,
    deleting_projects: Arc<Notify>,
}

impl WorkerWake {
    pub(crate) fn mail(&self) {
        self.mail.notify_one();
    }
    pub(crate) fn webhook(&self) {
        self.webhook.notify_one();
    }
    pub(crate) fn signing_keys(&self) {
        self.signing_keys.notify_one();
    }
    pub(crate) fn deleting_projects(&self) {
        self.deleting_projects.notify_one();
    }
}

pub(crate) struct RuntimeQueues {
    pub pool: PgPool,
    pub keys: VersionedKeyRing,
    pub registrations: Arc<ProviderRegistrations>,
    pub deployment: DeploymentId,
    pub mail: Arc<dyn MailTransport>,
    pub webhook: Arc<dyn WebhookTransport>,
}

pub(crate) struct ControlQueues {
    pub pool: PgPool,
    pub registrations: Arc<ProviderRegistrations>,
    pub deployment: DeploymentId,
}

enum QueueKind {
    Mail(Arc<RuntimeQueues>),
    Webhook(Arc<RuntimeQueues>),
    Signing(Arc<ControlQueues>),
    Deletion(Arc<ControlQueues>),
}

struct Queue {
    kind: QueueKind,
    metrics: Metrics,
    // Serialize claims so the per-project/endpoint lease counts see preceding local claims.
    gate: Mutex<()>,
    permits: Arc<Semaphore>,
    notify: Arc<Notify>,
    scheduled: watch::Sender<Option<Instant>>,
}

impl Queue {
    fn new(kind: QueueKind, notify: &Arc<Notify>, metrics: &Metrics) -> Arc<Self> {
        let concurrency = match kind {
            QueueKind::Mail(_) => MAIL_CONCURRENCY,
            QueueKind::Webhook(_) => WEBHOOK_CONCURRENCY,
            QueueKind::Signing(_) | QueueKind::Deletion(_) => 1,
        };
        Arc::new(Self {
            kind,
            metrics: metrics.clone(),
            permits: Arc::new(Semaphore::new(concurrency)),
            gate: Mutex::new(()),
            notify: notify.clone(),
            scheduled: watch::Sender::new(None),
        })
    }

    async fn next_due(&self) -> Result<Option<OffsetDateTime>, AppError> {
        match &self.kind {
            QueueKind::Mail(runtime) => outbox::next_due_mail(&runtime.pool).await,
            QueueKind::Webhook(runtime) => outbox::next_due_webhook(&runtime.pool).await,
            QueueKind::Signing(control) => {
                outbox::next_due_signing_key_operation(&control.pool).await
            }
            QueueKind::Deletion(control) => outbox::next_due_deleting_project(&control.pool).await,
        }
    }

    fn has_fallback_poll(&self) -> bool {
        match &self.kind {
            QueueKind::Signing(control) => control
                .registrations
                .signing_provisioners()
                .values()
                .any(|p| {
                    p.provisioning_semantics() == SigningProvisioningSemantics::StableOperation
                }),
            _ => true,
        }
    }

    fn name(&self) -> &'static str {
        match self.kind {
            QueueKind::Mail(_) => "mail",
            QueueKind::Webhook(_) => "webhook",
            QueueKind::Signing(_) => "signing_keys",
            QueueKind::Deletion(_) => "deleting_projects",
        }
    }

    async fn process(
        &self,
        max_items: u32,
        shutdown: watch::Receiver<bool>,
        wake: &WorkerWake,
        background: bool,
    ) -> Result<u64, AppError> {
        match &self.kind {
            QueueKind::Mail(runtime) => {
                process_deliveries(
                    &runtime.pool,
                    self,
                    (!background).then_some(max_items),
                    shutdown,
                    outbox::claim_mail,
                    {
                        let runtime = runtime.clone();
                        let metrics = self.metrics.clone();
                        move |claim| {
                            let metrics = metrics.clone();
                            let runtime = runtime.clone();
                            async move {
                                mail::deliver(
                                    &runtime.pool,
                                    &claim,
                                    &runtime.keys,
                                    &runtime.registrations,
                                    &runtime.deployment,
                                    runtime.mail.as_ref(),
                                    &metrics,
                                )
                                .await
                            }
                        }
                    },
                )
                .await
            }
            QueueKind::Webhook(runtime) => {
                process_deliveries(
                    &runtime.pool,
                    self,
                    (!background).then_some(max_items),
                    shutdown,
                    outbox::claim_webhook,
                    {
                        let runtime = runtime.clone();
                        let metrics = self.metrics.clone();
                        move |claim| {
                            let metrics = metrics.clone();
                            let runtime = runtime.clone();
                            async move {
                                webhooks::deliver(
                                    &runtime.pool,
                                    &claim,
                                    &runtime.keys,
                                    &runtime.registrations,
                                    &runtime.deployment,
                                    runtime.webhook.as_ref(),
                                    &metrics,
                                )
                                .await
                            }
                        }
                    },
                )
                .await
            }
            QueueKind::Signing(_) | QueueKind::Deletion(_) => {
                self.process_control(max_items, shutdown, wake).await
            }
        }
    }

    async fn process_control(
        &self,
        max_items: u32,
        mut shutdown: watch::Receiver<bool>,
        wake: &WorkerWake,
    ) -> Result<u64, AppError> {
        let _guard = tokio::select! {
            biased;
            _ = shutdown.wait_for(|done| *done) => return Ok(0),
            guard = self.gate.lock() => guard,
        };
        let mut processed = 0;
        for _ in 0..max_items {
            if stopped(&shutdown) {
                break;
            }
            let progress = match &self.kind {
                QueueKind::Signing(control) => {
                    let progress = outbox::reconcile_signing_key_operations(
                        &control.pool,
                        &control.registrations,
                        &control.deployment,
                    )
                    .await?;
                    if progress {
                        wake.deleting_projects();
                    }
                    progress
                }
                QueueKind::Deletion(control) => {
                    let progress =
                        outbox::finalize_deleting_projects(&control.pool, &control.registrations)
                            .await?;
                    if progress {
                        wake.signing_keys();
                    }
                    progress
                }
                _ => unreachable!("delivery queues use their own claim functions"),
            };
            if !progress {
                break;
            }
            processed += 1;
            self.metrics.items_processed(self.name(), 1);
        }
        Ok(processed)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum ManualDrain {
    Auth,
    Control,
}

impl ManualDrain {
    const fn label(self) -> &'static str {
        match self {
            Self::Auth => "manual_auth",
            Self::Control => "manual_control",
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct DrainService {
    wake: WorkerWake,
    metrics: Metrics,
    manual: Arc<Mutex<()>>,
    mail: Option<Arc<Queue>>,
    webhook: Option<Arc<Queue>>,
    signing: Option<Arc<Queue>>,
    deletion: Option<Arc<Queue>>,
}

impl DrainService {
    pub(crate) fn new(
        runtime: Option<RuntimeQueues>,
        control: Option<ControlQueues>,
        metrics: Metrics,
    ) -> Self {
        let wake = WorkerWake::default();
        let runtime = runtime.map(Arc::new);
        let control = control.map(Arc::new);
        Self {
            mail: runtime
                .as_ref()
                .map(|q| Queue::new(QueueKind::Mail(q.clone()), &wake.mail, &metrics)),
            webhook: runtime.map(|q| Queue::new(QueueKind::Webhook(q), &wake.webhook, &metrics)),
            signing: control
                .as_ref()
                .map(|q| Queue::new(QueueKind::Signing(q.clone()), &wake.signing_keys, &metrics)),
            deletion: control
                .map(|q| Queue::new(QueueKind::Deletion(q), &wake.deleting_projects, &metrics)),
            wake,
            metrics,
            manual: Arc::new(Mutex::new(())),
        }
    }

    pub(crate) fn metrics(&self) -> &Metrics {
        &self.metrics
    }

    pub(crate) fn wake(&self) -> WorkerWake {
        self.wake.clone()
    }

    pub(crate) fn runtime_only(&self) -> Self {
        Self {
            wake: self.wake(),
            metrics: self.metrics.clone(),
            manual: self.manual.clone(),
            mail: self.mail.clone(),
            webhook: self.webhook.clone(),
            ..Self::default()
        }
    }

    pub(crate) fn spawn(
        &self,
        mode: WorkerMode,
        idle_poll: Duration,
        shutdown: &watch::Receiver<bool>,
    ) -> Vec<JoinHandle<()>> {
        [&self.mail, &self.webhook, &self.signing, &self.deletion]
            .into_iter()
            .flatten()
            .map(|queue| {
                tokio::spawn(run_queue(
                    queue.clone(),
                    mode,
                    idle_poll,
                    self.wake(),
                    shutdown.clone(),
                ))
            })
            .collect()
    }

    pub(crate) async fn drain_once(
        &self,
        max_items: u32,
        trigger: ManualDrain,
    ) -> Result<MaintenanceDrainReport, AppError> {
        if !(1..=1_000).contains(&max_items) {
            return Err(AppError::new(
                ErrorKind::Invalid,
                "maintenance max items must be 1..=1000",
            ));
        }
        // A timed-out or disconnected caller stops admission of new claims, but any work that
        // already holds a database lease must reach its normal completion fence.
        let permit = self.manual.clone().try_lock_owned().map_err(|_| {
            AppError::new(ErrorKind::Unavailable, "maintenance drain already running")
        })?;
        let (keep_running, shutdown) = watch::channel(false);
        let service = self.clone();
        let result = tokio::spawn(async move {
            let _permit = permit;
            let result = Box::pin(service.drain(max_items, shutdown)).await;
            service.metrics.drain_run(trigger.label(), result.is_ok());
            result
        })
        .await;
        drop(keep_running);
        result.map_err(|cause| {
            AppError::new(ErrorKind::Internal, "join maintenance drain").with_cause(cause)
        })?
    }

    pub(crate) async fn wait_for_manual_drain(&self) {
        let _guard = self.manual.lock().await;
    }

    async fn drain(
        &self,
        max_items: u32,
        shutdown: watch::Receiver<bool>,
    ) -> Result<MaintenanceDrainReport, AppError> {
        // Let all active queues settle even if one failed; their leases and progress are independent.
        let (mail, webhooks, signing, deleting) = tokio::join!(
            process_queue(
                self.mail.as_deref(),
                max_items,
                &self.wake,
                shutdown.clone()
            ),
            process_queue(
                self.webhook.as_deref(),
                max_items,
                &self.wake,
                shutdown.clone()
            ),
            process_queue(
                self.signing.as_deref(),
                max_items,
                &self.wake,
                shutdown.clone()
            ),
            process_queue(self.deletion.as_deref(), max_items, &self.wake, shutdown),
        );
        let (mail_due, webhook_due, signing_due, deletion_due) = tokio::join!(
            next_due(self.mail.as_deref()),
            next_due(self.webhook.as_deref()),
            next_due(self.signing.as_deref()),
            next_due(self.deletion.as_deref()),
        );
        let (mail, webhooks, signing, deleting) = (mail?, webhooks?, signing?, deleting?);
        let next_due_at = [mail_due?, webhook_due?, signing_due?, deletion_due?]
            .into_iter()
            .flatten()
            .min()
            .map(|due| due.to_offset(UtcOffset::UTC).format(&Rfc3339))
            .transpose()
            .map_err(|cause| {
                AppError::new(ErrorKind::Internal, "format next maintenance due time")
                    .with_cause(cause)
            })?;
        Ok(MaintenanceDrainReport {
            mail_processed: mail,
            webhooks_processed: webhooks,
            signing_key_operations_processed: signing,
            deleting_projects_processed: deleting,
            next_due_at,
        })
    }
}

async fn process_queue(
    queue: Option<&Queue>,
    max_items: u32,
    wake: &WorkerWake,
    shutdown: watch::Receiver<bool>,
) -> Result<u64, AppError> {
    let Some(queue) = queue else {
        return Ok(0);
    };
    let result = queue.process(max_items, shutdown, wake, false).await;
    if !matches!(result, Ok(0)) {
        // Hand off retries in this queue even when a different queue still has a slow item.
        if let Err(error) = next_due(Some(queue)).await {
            error.log();
        }
    }
    result
}

async fn next_due(queue: Option<&Queue>) -> Result<Option<OffsetDateTime>, AppError> {
    let Some(queue) = queue else {
        return Ok(None);
    };
    let due = queue.next_due().await?;
    // A bounded manual drain reports overdue work for the scheduler to batch again. Future
    // deadlines, such as a retry or a lease, can be honored locally without another SQL query.
    if let Some(due) = due.filter(|due| *due > OffsetDateTime::now_utc()) {
        queue.scheduled.send_replace(Some(deadline_for(due, false)));
    }
    Ok(due)
}

fn deadline_for(due: OffsetDateTime, include_contention_delay: bool) -> Instant {
    let delay = Duration::try_from(due - OffsetDateTime::now_utc()).unwrap_or_default();
    let delay = if include_contention_delay && delay.is_zero() {
        CONTENTION_DELAY
    } else {
        delay
    };
    Instant::now() + delay
}

async fn wait_for_deadline(deadline: Option<Instant>) {
    if let Some(deadline) = deadline {
        sleep_until(deadline).await;
    } else {
        std::future::pending::<()>().await;
    }
}

fn stopped(shutdown: &watch::Receiver<bool>) -> bool {
    *shutdown.borrow() || shutdown.has_changed().is_err()
}

async fn run_queue(
    queue: Arc<Queue>,
    mode: WorkerMode,
    idle_poll: Duration,
    wake: WorkerWake,
    mut shutdown: watch::Receiver<bool>,
) {
    let embedded = mode == WorkerMode::Embedded;
    let idle = (embedded && queue.has_fallback_poll()).then_some(idle_poll);
    let mut scheduled = queue.scheduled.subscribe();
    let mut next_wake = embedded
        .then(Instant::now)
        .or(*scheduled.borrow_and_update());
    while !stopped(&shutdown) {
        tokio::select! {
            biased;
            _ = shutdown.wait_for(|done| *done) => break,
            () = queue.notify.notified() => (),
            _ = scheduled.changed() => {
                let due = *scheduled.borrow_and_update();
                next_wake = next_wake.into_iter().chain(due).min();
                continue;
            }
            () = wait_for_deadline(next_wake) => (),
        }
        let result = queue
            .process(DEFAULT_MAX_ITEMS, shutdown.clone(), &wake, true)
            .await;
        if stopped(&shutdown) {
            queue.metrics.drain_run("background", result.is_ok());
            break;
        }
        let due = queue.next_due().await;
        queue
            .metrics
            .drain_run("background", result.is_ok() && due.is_ok());
        let deadline = match (result, due) {
            (Ok(processed), Ok(due)) => due.map(|due| deadline_for(due, processed == 0)),
            (Err(error), _) | (_, Err(error)) => {
                error.log();
                Some(Instant::now() + CONTENTION_DELAY)
            }
        };
        next_wake = deadline
            .into_iter()
            .chain(idle.map(|idle| Instant::now() + idle))
            .min();
    }
}

async fn process_deliveries<ClaimFn, DeliverFn, Delivery>(
    pool: &PgPool,
    queue: &Queue,
    mut remaining: Option<u32>,
    mut shutdown: watch::Receiver<bool>,
    claim_next: ClaimFn,
    deliver: DeliverFn,
) -> Result<u64, AppError>
where
    ClaimFn: for<'a> AsyncFn(&'a PgPool) -> Result<Option<Claim>, AppError>,
    DeliverFn: Fn(Claim) -> Delivery,
    Delivery: Future<Output = Result<(), AppError>> + Send + 'static,
{
    let background = remaining.is_none();
    let mut deliveries = JoinSet::new();
    let mut processed = 0;
    let mut error = None;
    loop {
        let can_claim = !stopped(&shutdown) && remaining != Some(0) && error.is_none();
        if can_claim {
            // Background workers keep filling available slots; only explicit drains cap total
            // claims. Both share the same fair semaphore so neither can multiply the limit.
            let permit = tokio::select! {
                biased;
                _ = shutdown.wait_for(|done| *done) => continue,
                Some(result) = deliveries.join_next(), if !deliveries.is_empty() => {
                    record_delivery(queue, result, &mut processed, &mut error);
                    continue;
                }
                permit = queue.permits.clone().acquire_owned() => permit.expect("delivery semaphore is never closed"),
            };
            let claim = {
                let _guard = queue.gate.lock().await;
                if stopped(&shutdown) {
                    continue;
                }
                claim_next(pool).await
            };
            match claim {
                Ok(Some(claim)) => {
                    if let Some(remaining) = &mut remaining {
                        *remaining -= 1;
                    }
                    let delivery = deliver(claim);
                    deliveries.spawn(async move {
                        let _permit = permit;
                        delivery.await
                    });
                    continue;
                }
                Ok(None) => (),
                Err(cause) => error = Some(cause),
            }
        }
        if deliveries.is_empty() {
            break;
        }
        let listen = background && !stopped(&shutdown) && error.is_none();
        let deadline = if listen {
            match queue.next_due().await {
                Ok(due) => due.map(|due| deadline_for(due, true)),
                Err(cause) => {
                    error = Some(cause);
                    None
                }
            }
        } else {
            None
        };
        tokio::select! {
            biased;
            Some(result) = deliveries.join_next() => record_delivery(queue, result, &mut processed, &mut error),
            () = queue.notify.notified(), if listen => (),
            () = wait_for_deadline(deadline) => (),
        }
    }
    error.map_or(Ok(processed), Err)
}

fn record_delivery(
    queue: &Queue,
    result: Result<Result<(), AppError>, tokio::task::JoinError>,
    processed: &mut u64,
    error: &mut Option<AppError>,
) {
    match result {
        Ok(Ok(())) => {
            *processed += 1;
            queue.metrics.items_processed(queue.name(), 1);
        }
        Ok(Err(cause)) => {
            error.get_or_insert(cause);
        }
        Err(cause) => {
            error.get_or_insert_with(|| {
                AppError::new(ErrorKind::Internal, "join outbox delivery").with_cause(cause)
            });
        }
    }
}
