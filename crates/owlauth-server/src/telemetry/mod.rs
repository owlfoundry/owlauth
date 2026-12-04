pub(crate) mod config;
mod remote_write;
#[cfg(test)]
pub(crate) mod tests;

use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use opentelemetry::{
    KeyValue,
    metrics::{Counter, Histogram, Meter, MeterProvider as _, UpDownCounter},
};
use opentelemetry_otlp::{MetricExporter, Protocol, WithExportConfig as _, WithHttpConfig as _};
use opentelemetry_sdk::{
    Resource,
    error::{OTelSdkError, OTelSdkResult},
    metrics::{
        SdkMeterProvider, Temporality, data::ResourceMetrics, exporter::PushMetricExporter,
        periodic_reader_with_async_runtime::PeriodicReader,
    },
    runtime::Tokio,
};
use sqlx::PgPool;
use tokio::{runtime::Handle, sync::watch};
use uuid::Uuid;

use crate::{
    config::{ProcessMode, WorkerMode},
    error::{AppError, ErrorKind},
};
use config::TelemetryConfig;
use remote_write::RemoteWrite;

pub(crate) struct Telemetry {
    active: Option<ActiveTelemetry>,
    pub(crate) metrics: Metrics,
}

struct ActiveTelemetry {
    provider: SdkMeterProvider,
    cancel_exports: watch::Sender<ExportPhase>,
    runtime: Handle,
}

impl Telemetry {
    pub(crate) fn start(
        config: &TelemetryConfig,
        deployment_id: Option<&str>,
    ) -> Result<Self, AppError> {
        if config.otlp.is_none() && config.remote_write.is_none() {
            return Ok(Self {
                active: None,
                metrics: Metrics::default(),
            });
        }

        let otlp = config
            .otlp
            .as_ref()
            .map(|config| {
                MetricExporter::builder()
                    .with_http()
                    .with_protocol(Protocol::HttpBinary)
                    .with_http_client(http_client()?)
                    .with_endpoint(config.url.as_str())
                    .with_headers(config.headers.clone().into_iter().collect())
                    .with_timeout(config.timeout)
                    .with_temporality(Temporality::Cumulative)
                    .build()
                    .map(|exporter| (exporter, config.timeout))
                    .map_err(|_| {
                        AppError::new(ErrorKind::Invalid, "configure OTLP metrics exporter")
                    })
            })
            .transpose()?;
        let remote_write = config
            .remote_write
            .as_ref()
            .map(|remote| -> Result<_, AppError> {
                Ok(RemoteWrite::new(
                    http_client()?,
                    remote,
                    &config.external_labels,
                ))
            })
            .transpose()?;

        let mut resource = config.resource_attributes.clone();
        resource.retain(|_, value| !value.is_empty());
        resource.insert("service.name".into(), config.service_name.clone());
        // Each process must own distinct cumulative series, including after a restart.
        resource
            .entry("service.instance.id".into())
            .or_insert_with(|| Uuid::new_v4().to_string());
        if let Some(deployment_id) = deployment_id {
            resource.insert("deployment_id".into(), deployment_id.into());
        }
        if let Some(source) = config
            .external_labels
            .get("source")
            .filter(|value| !value.is_empty())
        {
            resource.insert("source".into(), source.clone());
        }
        let resource = Resource::builder_empty()
            .with_attributes(
                resource
                    .into_iter()
                    .map(|(key, value)| KeyValue::new(key, value)),
            )
            .build();
        let (cancel_exports, cancelled) = watch::channel(ExportPhase::Running);
        let exporter = Exporters {
            otlp,
            remote_write,
            cancelled,
        };
        // Both sends start together. A single collection stays in flight until both sends finish.
        let reader = PeriodicReader::builder(exporter, Tokio)
            .with_interval(config.interval)
            .with_timeout(Duration::from_secs(65))
            .build();
        let provider = SdkMeterProvider::builder()
            .with_resource(resource)
            .with_reader(reader)
            .build();
        let metrics = Metrics::new(&provider.meter("owlauth-server"));
        Ok(Self {
            active: Some(ActiveTelemetry {
                provider,
                cancel_exports,
                runtime: Handle::current(),
            }),
            metrics,
        })
    }

    pub(crate) fn observe_server(
        &self,
        mode: ProcessMode,
        worker_mode: WorkerMode,
        start: SystemTime,
        pools: [(&'static str, Option<(&PgPool, u32)>); 3],
    ) {
        let Some(ActiveTelemetry { provider, .. }) = &self.active else {
            return;
        };
        let meter = provider.meter("owlauth-server");
        let mode = match mode {
            ProcessMode::All => "all",
            ProcessMode::Auth => "auth",
            ProcessMode::Control => "control",
        };
        let worker = match worker_mode {
            WorkerMode::Embedded => "embedded",
            WorkerMode::OnDemand => "on_demand",
        };
        meter
            .u64_observable_gauge("owlauth_info")
            .with_callback(move |gauge| {
                gauge.observe(
                    1,
                    &attrs([
                        ("mode", mode),
                        ("worker_mode", worker),
                        ("version", env!("CARGO_PKG_VERSION")),
                    ]),
                );
            })
            .build();
        let seconds = start
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        meter
            .u64_observable_gauge("owlauth_process_start_time_seconds")
            .with_unit("s")
            .with_callback(move |gauge| {
                gauge.observe(seconds, &[]);
            })
            .build();
        let pools: Vec<_> = pools
            .into_iter()
            .filter_map(|(name, entry)| {
                let (pool, max) = entry?;
                Some((name, pool.clone(), u64::from(max)))
            })
            .collect();
        meter
            .u64_observable_gauge("owlauth_db_pool_connections")
            .with_callback(move |gauge| {
                for (name, pool, max) in &pools {
                    // SQLx's in-memory counters; do not open a connection or wake PostgreSQL here.
                    let size = u64::from(pool.size());
                    let idle = (pool.num_idle() as u64).min(size);
                    for (state, value) in [("in_use", size - idle), ("idle", idle), ("max", *max)] {
                        gauge.observe(value, &attrs([("pool", name), ("state", state)]));
                    }
                }
            })
            .build();
    }

    pub(crate) async fn shutdown(self) {
        self.shutdown_with_budget(Duration::from_secs(5)).await;
    }

    async fn shutdown_with_budget(mut self, budget: Duration) {
        let Some(ActiveTelemetry {
            provider,
            cancel_exports,
            runtime,
        }) = self.active.take()
        else {
            return;
        };
        // The SDK exposes synchronous flush/shutdown over an asynchronous reader.
        // Stop any periodic send already waiting on a stale snapshot before flushing the latest data.
        cancel_exports.send_replace(ExportPhase::Flushing);
        let phase = cancel_exports.clone();
        let done = runtime.spawn_blocking(move || {
            let flushed = provider.force_flush().is_ok();
            // SDK shutdown also collects; suppress its duplicate send after our explicit flush.
            phase.send_replace(ExportPhase::Stopped);
            let shut_down = provider.shutdown().is_ok();
            flushed && shut_down
        });
        if !matches!(tokio::time::timeout(budget, done).await, Ok(Ok(true))) {
            // Cancel in-flight exports when the budget expires, including the SDK's final collection.
            // The reader can then release the blocking task without waiting for receiver I/O.
            cancel_exports.send_replace(ExportPhase::Stopped);
            tracing::warn!("Metrics shutdown did not complete successfully within its deadline");
        }
    }
}

impl Drop for Telemetry {
    fn drop(&mut self) {
        if let Some(ActiveTelemetry {
            provider,
            cancel_exports,
            runtime,
        }) = self.active.take()
        {
            cancel_exports.send_replace(ExportPhase::Stopped);
            // The shutdown of an async reader waits synchronously for a runtime task. Drop the
            // provider off the executor, even when an embedding application cancels serving.
            drop(runtime.spawn_blocking(move || drop(provider)));
        }
    }
}

fn http_client() -> Result<reqwest::Client, AppError> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| AppError::new(ErrorKind::Invalid, "configure metrics HTTP transport"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExportPhase {
    Running,
    Flushing,
    Stopped,
}

struct Exporters {
    otlp: Option<(MetricExporter, Duration)>,
    remote_write: Option<RemoteWrite>,
    cancelled: watch::Receiver<ExportPhase>,
}

impl PushMetricExporter for Exporters {
    async fn export(&self, metrics: &ResourceMetrics) -> OTelSdkResult {
        let otlp = async {
            if let Some((exporter, timeout)) = &self.otlp {
                let kind = match tokio::time::timeout(*timeout, exporter.export(metrics)).await {
                    Ok(Ok(())) => return Ok(()),
                    Ok(Err(_)) => "export",
                    Err(_) => "timeout",
                };
                tracing::warn!(kind, "OTLP metrics export failed");
                return Err(OTelSdkError::InternalFailure(
                    "OTLP metrics export failed".into(),
                ));
            }
            Ok(())
        };
        let remote_write = async {
            match &self.remote_write {
                Some(exporter) => exporter.export(metrics).await,
                None => Ok(()),
            }
        };
        let mut cancelled = self.cancelled.clone();
        if *cancelled.borrow_and_update() == ExportPhase::Stopped {
            return Ok(());
        }
        tokio::select! {
            biased;
            _ = cancelled.changed() => Err(OTelSdkError::InternalFailure("metrics export interrupted by shutdown".into())),
            result = async {
                let (otlp, remote_write) = tokio::join!(otlp, remote_write);
                otlp.and(remote_write)
            } => result,
        }
    }

    fn force_flush(&self) -> OTelSdkResult {
        let otlp = self
            .otlp
            .as_ref()
            .map_or(Ok(()), |(exporter, _)| exporter.force_flush());
        let remote = self
            .remote_write
            .as_ref()
            .map_or(Ok(()), PushMetricExporter::force_flush);
        otlp.and(remote)
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        let otlp = self.otlp.as_ref().map_or(Ok(()), |(exporter, _)| {
            exporter.shutdown_with_timeout(timeout)
        });
        let remote = self
            .remote_write
            .as_ref()
            .map_or(Ok(()), |exporter| exporter.shutdown_with_timeout(timeout));
        otlp.and(remote)
    }

    fn temporality(&self) -> Temporality {
        Temporality::Cumulative
    }
}

/// Cheap clone of per-process instruments. In disabled mode there is no SDK provider or reader.
#[derive(Clone, Default)]
pub(crate) struct Metrics(Option<Arc<Instruments>>);

struct Instruments {
    readiness: Counter<u64>,
    requests: Counter<u64>,
    request_duration: Histogram<f64>,
    requests_in_flight: UpDownCounter<i64>,
    request_timeouts: Counter<u64>,
    auth_events: Counter<u64>,
    token_introspections: Counter<u64>,
    server_api_auth: Counter<u64>,
    upstream_requests: Counter<u64>,
    upstream_duration: Histogram<f64>,
    delivery_attempts: Counter<u64>,
    delivery_duration: Histogram<f64>,
    drain_runs: Counter<u64>,
    items_processed: Counter<u64>,
    prune_rows: Counter<u64>,
    prune_duration: Histogram<f64>,
}

#[derive(Clone, Copy)]
pub(crate) struct HttpLabels<'a> {
    pub plane: &'static str,
    pub method: &'static str,
    pub route: &'a str,
    pub group: &'static str,
}

fn attrs<const N: usize>(values: [(&'static str, &'static str); N]) -> [KeyValue; N] {
    values.map(|(key, value)| KeyValue::new(key, value))
}

impl Metrics {
    fn new(m: &Meter) -> Self {
        let histogram = |name, bounds: &[f64]| {
            m.f64_histogram(name)
                .with_unit("s")
                .with_boundaries(bounds.to_vec())
                .build()
        };
        Self(Some(Arc::new(Instruments {
            readiness: m.u64_counter("owlauth_readiness_checks").build(),
            requests: m.u64_counter("owlauth_http_requests").build(),
            request_duration: histogram(
                "owlauth_http_request_duration_seconds",
                &[
                    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 25.0,
                ],
            ),
            requests_in_flight: m
                .i64_up_down_counter("owlauth_http_requests_in_flight")
                .build(),
            request_timeouts: m.u64_counter("owlauth_http_request_timeouts").build(),
            auth_events: m.u64_counter("owlauth_auth_events").build(),
            token_introspections: m.u64_counter("owlauth_token_introspections").build(),
            server_api_auth: m.u64_counter("owlauth_server_api_auth").build(),
            upstream_requests: m.u64_counter("owlauth_upstream_requests").build(),
            upstream_duration: histogram(
                "owlauth_upstream_request_duration_seconds",
                &[0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0],
            ),
            delivery_attempts: m.u64_counter("owlauth_delivery_attempts").build(),
            delivery_duration: histogram(
                "owlauth_delivery_duration_seconds",
                &[0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0],
            ),
            drain_runs: m.u64_counter("owlauth_worker_drain_runs").build(),
            items_processed: m.u64_counter("owlauth_worker_items_processed").build(),
            prune_rows: m.u64_counter("owlauth_maintenance_prune_rows").build(),
            prune_duration: histogram(
                "owlauth_maintenance_prune_duration_seconds",
                &[0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0],
            ),
        })))
    }

    pub(crate) fn readiness(&self, plane: &'static str, ok: bool) {
        if let Some(m) = &self.0 {
            m.readiness.add(
                1,
                &attrs([
                    ("plane", plane),
                    ("result", if ok { "ok" } else { "error" }),
                ]),
            );
        }
    }

    pub(crate) fn begin_request(&self, plane: &'static str) -> InFlight<'_> {
        let counter = self.0.as_ref().map(|m| &m.requests_in_flight);
        if let Some(counter) = counter {
            counter.add(1, &attrs([("plane", plane)]));
        }
        InFlight { counter, plane }
    }

    pub(crate) fn http_request(
        &self,
        labels: HttpLabels<'_>,
        status: u16,
        timed_out: bool,
        duration: Duration,
    ) {
        if let Some(m) = &self.0 {
            let HttpLabels {
                plane,
                method,
                route,
                group,
            } = labels;
            let class = match status {
                200..=299 => Some("2xx"),
                300..=399 => Some("3xx"),
                400..=499 => Some("4xx"),
                500..=599 => Some("5xx"),
                _ => None,
            };
            if let Some(class) = class {
                m.requests.add(
                    1,
                    &[
                        KeyValue::new("plane", plane),
                        KeyValue::new("method", method),
                        KeyValue::new("route", route.to_owned()),
                        KeyValue::new("status_class", class),
                    ],
                );
            }
            m.request_duration.record(
                duration.as_secs_f64(),
                &attrs([("plane", plane), ("route_group", group)]),
            );
            if timed_out {
                m.request_timeouts.add(1, &attrs([("plane", plane)]));
            }
        }
    }

    pub(crate) fn auth_event(&self, flow: &'static str, result: Result<(), ErrorKind>) {
        if let Some(m) = &self.0 {
            m.auth_events.add(
                1,
                &attrs([
                    ("flow", flow),
                    ("outcome", result.map_or_else(auth_error, |()| "success")),
                ]),
            );
        }
    }

    pub(crate) fn introspection(&self, result: Result<bool, ()>) {
        if let Some(m) = &self.0 {
            let outcome = match result {
                Ok(true) => "active",
                Ok(false) => "inactive",
                Err(()) => "error",
            };
            m.token_introspections
                .add(1, &attrs([("outcome", outcome)]));
        }
    }

    pub(crate) fn server_api_auth(&self, admitted: bool) {
        if let Some(m) = &self.0 {
            m.server_api_auth.add(
                1,
                &attrs([("outcome", if admitted { "admitted" } else { "rejected" })]),
            );
        }
    }

    pub(crate) fn upstream(
        &self,
        provider: &'static str,
        operation: &'static str,
        outcome: &'static str,
        start: Instant,
    ) {
        if let Some(m) = &self.0 {
            let labels = [("provider_kind", provider), ("operation", operation)];
            m.upstream_duration
                .record(start.elapsed().as_secs_f64(), &attrs(labels));
            m.upstream_requests
                .add(1, &attrs([labels[0], labels[1], ("outcome", outcome)]));
        }
    }

    pub(crate) fn delivery(&self, channel: &'static str, outcome: &'static str, start: Instant) {
        if let Some(m) = &self.0 {
            m.delivery_attempts
                .add(1, &attrs([("channel", channel), ("outcome", outcome)]));
            m.delivery_duration.record(
                start.elapsed().as_secs_f64(),
                &attrs([("channel", channel)]),
            );
        }
    }

    pub(crate) fn drain_run(&self, trigger: &'static str, ok: bool) {
        if let Some(m) = &self.0 {
            m.drain_runs.add(
                1,
                &attrs([
                    ("trigger", trigger),
                    ("outcome", if ok { "success" } else { "error" }),
                ]),
            );
        }
    }

    pub(crate) fn items_processed(&self, queue: &'static str, count: u64) {
        if let Some(m) = &self.0 {
            m.items_processed.add(count, &attrs([("queue", queue)]));
        }
    }

    pub(crate) fn prune_rows(&self, table: &'static str, count: u64) {
        if let Some(m) = &self.0 {
            m.prune_rows.add(count, &attrs([("table", table)]));
        }
    }

    pub(crate) fn prune_duration(&self, start: Instant) {
        if let Some(m) = &self.0 {
            m.prune_duration.record(start.elapsed().as_secs_f64(), &[]);
        }
    }
}

pub(crate) struct InFlight<'a> {
    counter: Option<&'a UpDownCounter<i64>>,
    plane: &'static str,
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        if let Some(counter) = self.counter {
            counter.add(-1, &attrs([("plane", self.plane)]));
        }
    }
}

const fn auth_error(kind: ErrorKind) -> &'static str {
    match kind {
        ErrorKind::Invalid => "invalid",
        ErrorKind::Unauthorized => "unauthorized",
        ErrorKind::Forbidden => "forbidden",
        ErrorKind::Conflict => "conflict",
        ErrorKind::NotFound => "not_found",
        ErrorKind::Unavailable => "unavailable",
        ErrorKind::Internal => "internal",
    }
}
