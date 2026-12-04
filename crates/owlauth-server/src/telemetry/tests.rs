use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    routing::post,
};
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use prost::Message as _;
use sqlx::postgres::PgPoolOptions;
use tokio::{net::TcpListener, task::JoinHandle};

use super::{
    Metrics, Telemetry, TelemetryConfig,
    remote_write::{TimeSeries, WriteRequest},
};

#[derive(Clone, Default)]
struct Receipts(Arc<Mutex<Vec<Receipt>>>);

struct Receipt {
    headers: HeaderMap,
    body: Bytes,
}

async fn receive(State(receipts): State<Receipts>, headers: HeaderMap, body: Bytes) -> StatusCode {
    receipts.0.lock().unwrap().push(Receipt { headers, body });
    StatusCode::OK
}

async fn mock() -> (String, Receipts, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let receipts = Receipts::default();
    let app = Router::new()
        .route("/write", post(receive))
        .route("/v1/metrics", post(receive))
        .with_state(receipts.clone());
    let server = tokio::spawn(async { axum::serve(listener, app).await.unwrap() });
    (address, receipts, server)
}

fn decode(receipt: &Receipt) -> WriteRequest {
    let body = snap::raw::Decoder::new()
        .decompress_vec(&receipt.body)
        .unwrap();
    WriteRequest::decode(body.as_slice()).unwrap()
}

fn label<'a>(series: &'a TimeSeries, name: &str) -> Option<&'a str> {
    series
        .labels
        .iter()
        .find(|label| label.name == name)
        .map(|label| label.value.as_str())
}

#[tokio::test]
async fn both_receivers_get_the_same_collection_with_a_shutdown_flush() {
    use opentelemetry::{KeyValue, metrics::MeterProvider as _};

    let (address, receipts, server) = mock().await;
    let settings = TelemetryConfig::load(&|key| match key {
        "OTEL_EXPORTER_OTLP_ENDPOINT" => Some(address.clone()),
        "OTEL_EXPORTER_OTLP_HEADERS" => Some("x-test=otlp-header".into()),
        "OTEL_RESOURCE_ATTRIBUTES" => {
            Some("source=resource-value,region.name=example,empty=".into())
        }
        "OWLAUTH_METRICS_REMOTE_WRITE_URL" => Some(format!("{address}/write")),
        "OWLAUTH_METRICS_REMOTE_WRITE_BEARER_TOKEN" => Some("example-test-token".into()),
        "OWLAUTH_METRICS_EXTERNAL_LABELS" => Some(
            "source=external-value,9-zone=zone,blank=,deployment_id=overridden,instance=overridden"
                .into(),
        ),
        "OWLAUTH_METRICS_REMOTE_WRITE_MAX_SAMPLES" => Some("10".into()),
        _ => None,
    })
    .unwrap();
    let telemetry = Telemetry::start(&settings, Some("test-deployment")).unwrap();
    let meter = telemetry
        .active
        .as_ref()
        .unwrap()
        .provider
        .meter("wire-test");
    let attributes = [
        KeyValue::new("attr.example", "value"),
        KeyValue::new("blank_point", ""),
    ];
    meter
        .u64_counter("test.requests")
        .build()
        .add(2, &attributes);
    meter.u64_counter("already_total").build().add(3, &[]);
    meter
        .i64_up_down_counter("test.inflight")
        .build()
        .add(-1, &[]);
    meter.u64_gauge("test.gauge").build().record(42, &[]);
    let histogram = meter
        .f64_histogram("test_duration_seconds")
        .with_unit("s")
        .with_boundaries(vec![0.25, 1.0])
        .build();
    for value in [0.125, 0.5, 2.0] {
        histogram.record(value, &[]);
    }
    for i in 0..12 {
        meter
            .u64_gauge("chunk_test")
            .build()
            .record(1, &[KeyValue::new("index", i)]);
    }
    telemetry.shutdown().await;

    check_wire(&receipts.0.lock().unwrap());
    server.abort();
}

fn check_wire(receipts: &[Receipt]) {
    let mut series = Vec::new();
    let mut otlp = None;
    let mut remote_batches = 0;
    for receipt in receipts {
        assert_eq!(
            receipt.headers[header::CONTENT_TYPE],
            "application/x-protobuf"
        );
        if receipt.headers.contains_key(header::CONTENT_ENCODING) {
            remote_batches += 1;
            assert_eq!(receipt.headers[header::CONTENT_ENCODING], "snappy");
            assert_eq!(
                receipt.headers["X-Prometheus-Remote-Write-Version"],
                "0.1.0"
            );
            assert_eq!(
                receipt.headers[header::AUTHORIZATION],
                "Bearer example-test-token"
            );
            let batch = decode(receipt);
            assert!(!batch.timeseries.is_empty() && batch.timeseries.len() <= 10);
            for series in &batch.timeseries {
                assert!(
                    series
                        .labels
                        .windows(2)
                        .all(|labels| labels[0].name < labels[1].name)
                );
                assert!(series.labels.iter().all(|pair| !pair.value.is_empty()));
                assert_eq!(label(series, "source"), Some("external-value"));
                assert_eq!(label(series, "deployment_id"), Some("test-deployment"));
                assert_eq!(label(series, "service_name"), Some("owlauth-server"));
                assert_eq!(label(series, "region_name"), Some("example"));
                assert_eq!(label(series, "_9_zone"), Some("zone"));
                assert_eq!(series.samples.len(), 1);
                assert!(series.samples[0].timestamp > 0);
            }
            series.extend(batch.timeseries);
        } else {
            assert_eq!(receipt.headers["x-test"], "otlp-header");
            otlp = Some(ExportMetricsServiceRequest::decode(receipt.body.clone()).unwrap());
        }
    }
    assert!(remote_batches >= 3);
    check_remote_samples(&series);
    check_otlp(&otlp.unwrap(), &series);
}

fn check_remote_samples(series: &[TimeSeries]) {
    let find = |name, bound| {
        series
            .iter()
            .find(|s| label(s, "__name__") == Some(name) && label(s, "le") == bound)
            .unwrap()
    };
    for (name, bound, value) in [
        ("test_requests_total", None, 2.0),
        ("already_total", None, 3.0),
        ("test_inflight", None, -1.0),
        ("test_gauge", None, 42.0),
        ("test_duration_seconds_bucket", Some("0.25"), 1.0),
        ("test_duration_seconds_bucket", Some("1"), 2.0),
        ("test_duration_seconds_bucket", Some("+Inf"), 3.0),
        ("test_duration_seconds_sum", None, 2.625),
        ("test_duration_seconds_count", None, 3.0),
    ] {
        assert!((find(name, bound).samples[0].value - value).abs() < f64::EPSILON);
    }
    assert_eq!(
        label(find("test_requests_total", None), "attr_example"),
        Some("value")
    );
}

fn check_otlp(otlp: &ExportMetricsServiceRequest, series: &[TimeSeries]) {
    use opentelemetry_proto::tonic::metrics::v1::{AggregationTemporality, metric::Data};
    let metric = otlp
        .resource_metrics
        .iter()
        .flat_map(|resource| &resource.scope_metrics)
        .flat_map(|scope| &scope.metrics)
        .find(|m| m.name == "test_duration_seconds")
        .unwrap();
    assert_eq!(metric.unit, "s");
    let Some(Data::Histogram(histogram)) = &metric.data else {
        panic!("expected OTLP histogram")
    };
    assert_eq!(
        histogram.aggregation_temporality,
        AggregationTemporality::Cumulative as i32
    );
    assert_eq!(histogram.data_points[0].explicit_bounds, [0.25, 1.0]);
    assert_eq!(histogram.data_points[0].bucket_counts, [1, 1, 1]);
    let time_ms = histogram.data_points[0].time_unix_nano / 1_000_000;
    assert!(series.iter().any(
        |s| label(s, "__name__") == Some("test_duration_seconds_count")
            && u64::try_from(s.samples[0].timestamp).unwrap() == time_ms
    ));
}

pub(crate) struct Capture {
    pub(crate) telemetry: Telemetry,
    receipts: Receipts,
    server: JoinHandle<()>,
}

impl Capture {
    pub(crate) async fn start() -> Self {
        let (address, receipts, server) = mock().await;
        let config = TelemetryConfig::load(&|key| {
            (key == "OWLAUTH_METRICS_REMOTE_WRITE_URL").then(|| format!("{address}/write"))
        })
        .unwrap();
        let telemetry = Telemetry::start(&config, Some("test")).unwrap();
        Self {
            telemetry,
            receipts,
            server,
        }
    }

    pub(crate) fn metrics(&self) -> Metrics {
        self.telemetry.metrics.clone()
    }

    pub(crate) async fn finish(self) -> Snapshot {
        self.telemetry.shutdown().await;
        self.server.abort();
        let receipts = self.receipts.0.lock().unwrap();
        Snapshot(
            receipts
                .iter()
                .flat_map(|receipt| decode(receipt).timeseries)
                .collect(),
        )
    }
}

pub(crate) struct Snapshot(Vec<TimeSeries>);

impl Snapshot {
    pub(crate) fn value(&self, metric: &str, attributes: &[(&str, &str)]) -> Option<f64> {
        self.0
            .iter()
            .rev()
            .find(|s| {
                label(s, "__name__") == Some(metric)
                    && attributes
                        .iter()
                        .all(|(key, value)| label(s, key) == Some(*value))
            })
            .map(|s| s.samples[0].value)
    }

    pub(crate) fn has_label_fragment(&self, fragment: &str) -> bool {
        self.0
            .iter()
            .any(|s| s.labels.iter().any(|label| label.value.contains(fragment)))
    }
}

#[tokio::test]
async fn observable_pool_metrics_need_no_connection() {
    use crate::config::{ProcessMode, WorkerMode};
    let receiver = Capture::start().await;
    let db = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(7)
        .connect_lazy(&format!(
            "postgres://user@{}/test",
            db.local_addr().unwrap()
        ))
        .unwrap();
    receiver.telemetry.observe_server(
        ProcessMode::Auth,
        WorkerMode::OnDemand,
        super::UNIX_EPOCH + Duration::from_secs(1234),
        [
            ("runtime", Some((&pool, 7))),
            ("server", None),
            ("control", None),
        ],
    );
    let snapshot = receiver.finish().await;
    for (state, value) in [("in_use", 0.0), ("idle", 0.0), ("max", 7.0)] {
        assert_eq!(
            snapshot.value(
                "owlauth_db_pool_connections",
                &[("pool", "runtime"), ("state", state)]
            ),
            Some(value)
        );
    }
    assert_eq!(
        snapshot.value("owlauth_process_start_time_seconds", &[]),
        Some(1234.0)
    );
    assert_eq!(
        snapshot.value(
            "owlauth_info",
            &[
                ("mode", "auth"),
                ("worker_mode", "on_demand"),
                ("version", env!("CARGO_PKG_VERSION"))
            ]
        ),
        Some(1.0)
    );
    assert_eq!(
        snapshot.value("owlauth_db_pool_connections", &[("pool", "control")]),
        None
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(30), db.accept())
            .await
            .is_err()
    );
}

#[test]
fn disabled_metrics_need_no_runtime() {
    let config = TelemetryConfig::load(&|_| None).unwrap();
    let telemetry = Telemetry::start(&config, Some("test")).unwrap();
    assert!(telemetry.active.is_none());
    assert!(telemetry.metrics.0.is_none());
}

#[tokio::test]
async fn stalled_periodic_export_cannot_prevent_a_shutdown_flush() {
    use tokio::sync::Notify;

    let (address, receipts, server) = mock().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled = Arc::new(Notify::new());
    let blocked = Router::new().route(
        "/v1/metrics",
        post({
            let stalled = stalled.clone();
            move || async move {
                stalled.notify_one();
                std::future::pending::<StatusCode>().await
            }
        }),
    );
    let otlp = format!("http://{}", listener.local_addr().unwrap());
    let stalled_server = tokio::spawn(async { axum::serve(listener, blocked).await.unwrap() });
    let mut config = TelemetryConfig::load(&|key| match key {
        "OWLAUTH_METRICS_REMOTE_WRITE_URL" => Some(format!("{address}/write")),
        "OTEL_EXPORTER_OTLP_ENDPOINT" => Some(otlp.clone()),
        _ => None,
    })
    .unwrap();
    config.interval = Duration::from_millis(25);
    let telemetry = Telemetry::start(&config, Some("test")).unwrap();
    telemetry.metrics.drain_run("background", true);
    tokio::time::timeout(Duration::from_secs(2), stalled.notified())
        .await
        .unwrap();
    telemetry.metrics.drain_run("background", true);
    let timeout = Duration::from_millis(500);
    tokio::time::timeout(
        Duration::from_secs(2),
        telemetry.shutdown_with_budget(timeout),
    )
    .await
    .unwrap();
    let snapshot = Snapshot(
        receipts
            .0
            .lock()
            .unwrap()
            .iter()
            .flat_map(|receipt| decode(receipt).timeseries)
            .collect(),
    );
    assert_eq!(
        snapshot.value(
            "owlauth_worker_drain_runs_total",
            &[("trigger", "background")]
        ),
        Some(2.0)
    );
    server.abort();
    stalled_server.abort();
}

#[test]
fn dropping_telemetry_from_a_current_thread_runtime_does_not_block() {
    let (tx, rx) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let config = TelemetryConfig::load(&|key| match key {
                "OTEL_METRICS_EXPORTER" => Some("otlp".into()),
                _ => None,
            })
            .unwrap();
            drop(Telemetry::start(&config, Some("test")).unwrap());
        });
        drop(runtime);
        tx.send(()).unwrap();
    });
    rx.recv_timeout(Duration::from_secs(3)).unwrap();
    thread.join().unwrap();
}

#[tokio::test]
async fn remote_write_retries_server_errors_but_not_client_rejections() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    for (status, count) in [
        (StatusCode::SERVICE_UNAVAILABLE, 2),
        (StatusCode::UNAUTHORIZED, 1),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/write", listener.local_addr().unwrap());
        let seen = Arc::new(AtomicUsize::new(0));
        let router = Router::new().route(
            "/write",
            post({
                let seen = seen.clone();
                move || async move {
                    if seen.fetch_add(1, Ordering::Relaxed) == 0 {
                        status
                    } else {
                        StatusCode::OK
                    }
                }
            }),
        );
        let server = tokio::spawn(async { axum::serve(listener, router).await.unwrap() });
        let config = TelemetryConfig::load(&|key| {
            (key == "OWLAUTH_METRICS_REMOTE_WRITE_URL").then(|| url.clone())
        })
        .unwrap();
        let telemetry = Telemetry::start(&config, Some("test")).unwrap();
        telemetry.metrics.drain_run("background", true);
        telemetry.shutdown().await;
        assert_eq!(seen.load(Ordering::Relaxed), count);
        server.abort();
    }
}
