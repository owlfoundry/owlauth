use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use opentelemetry::{KeyValue, Value};
use opentelemetry_sdk::{
    error::{OTelSdkError, OTelSdkResult},
    metrics::{
        Temporality,
        data::{AggregatedMetrics, MetricData, ResourceMetrics, ScopeMetrics},
        exporter::PushMetricExporter,
    },
};
use prost::Message as _;
use reqwest::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, HeaderValue, USER_AGENT};
use url::Url;
use zeroize::Zeroizing;

use super::config::RemoteWriteConfig;

#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct WriteRequest {
    #[prost(message, repeated, tag = "1")]
    pub timeseries: Vec<TimeSeries>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct TimeSeries {
    #[prost(message, repeated, tag = "1")]
    pub labels: Vec<Label>,
    #[prost(message, repeated, tag = "2")]
    pub samples: Vec<Sample>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Label {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, tag = "2")]
    pub value: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Sample {
    #[prost(double, tag = "1")]
    pub value: f64,
    #[prost(int64, tag = "2")]
    pub timestamp: i64,
}

pub(super) struct RemoteWrite {
    client: reqwest::Client,
    endpoint: Url,
    authorization: Option<HeaderValue>,
    max_samples: usize,
    timeout: Duration,
    external: Labels,
    shutdown: AtomicBool,
}

type Labels = BTreeMap<String, String>;

impl RemoteWrite {
    pub(super) fn new(
        client: reqwest::Client,
        config: &RemoteWriteConfig,
        external: &Labels,
    ) -> Self {
        let authorization = config.bearer.as_ref().map(|token| {
            let raw = Zeroizing::new(format!("Bearer {}", token.as_str()));
            let mut value = HeaderValue::from_str(&raw).expect("validated Bearer token");
            value.set_sensitive(true);
            value
        });
        let mut external = external
            .iter()
            .filter(|(_, value)| !value.is_empty())
            .map(|(name, value)| (sanitize(name), value.clone()))
            .collect::<Labels>();
        external.retain(|name, _| {
            !name.starts_with("__")
                && !matches!(
                    name.as_str(),
                    "le" | "instance" | "service_instance_id" | "deployment_id"
                )
        });
        Self {
            client,
            endpoint: config.url.clone(),
            authorization,
            max_samples: config.max_samples,
            timeout: config.timeout,
            external,
            shutdown: AtomicBool::new(false),
        }
    }

    async fn send(&self, metrics: &ResourceMetrics) -> OTelSdkResult {
        let mut series = translate(metrics, &self.external).into_iter();
        loop {
            // Each translated series contains one sample at this collection's timestamp.
            let timeseries: Vec<_> = series.by_ref().take(self.max_samples).collect();
            if timeseries.is_empty() {
                return Ok(());
            }
            let body = WriteRequest { timeseries }.encode_to_vec();
            let compressed = snap::raw::Encoder::new()
                .compress_vec(&body)
                .map_err(|_| failure("compression"))?;
            let mut request = self
                .client
                .post(self.endpoint.clone())
                .header(CONTENT_ENCODING, "snappy")
                .header(CONTENT_TYPE, "application/x-protobuf")
                .header(
                    USER_AGENT,
                    concat!("owlauth-server/", env!("CARGO_PKG_VERSION")),
                )
                .header("X-Prometheus-Remote-Write-Version", "0.1.0")
                .body(compressed);
            if let Some(auth) = &self.authorization {
                request = request.header(AUTHORIZATION, auth.clone());
            }
            send_batch(&request).await?;
        }
    }
}

async fn send_batch(request: &reqwest::RequestBuilder) -> OTelSdkResult {
    let mut backoff = Duration::from_millis(250);
    loop {
        let response = request
            .try_clone()
            .expect("remote write uses a buffered body")
            .send()
            .await
            .map_err(|error| {
                failure(if error.is_timeout() {
                    "timeout"
                } else if error.is_connect() {
                    "connect"
                } else {
                    "network"
                })
            })?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        tracing::warn!(
            status = status.as_u16(),
            "Prometheus remote write export failed"
        );
        if !status.is_server_error() {
            return Err(OTelSdkError::InternalFailure(
                "remote write receiver rejected metrics".into(),
            ));
        }
        // Retry 5xx in order, within the export-wide timeout. Never buffer failed batches
        // across collection intervals or retry receiver rejections such as 401 and 429.
        drop(response);
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(2));
    }
}

fn failure(kind: &'static str) -> OTelSdkError {
    tracing::warn!(kind, "Prometheus remote write export failed");
    OTelSdkError::InternalFailure(format!("remote write export failed ({kind})"))
}

impl PushMetricExporter for RemoteWrite {
    async fn export(&self, metrics: &ResourceMetrics) -> OTelSdkResult {
        if self.shutdown.load(Ordering::Relaxed) {
            return Err(OTelSdkError::AlreadyShutdown);
        }
        tokio::time::timeout(self.timeout, self.send(metrics))
            .await
            .map_err(|_| failure("timeout"))?
    }

    fn force_flush(&self) -> OTelSdkResult {
        Ok(())
    }

    fn shutdown_with_timeout(&self, _: Duration) -> OTelSdkResult {
        self.shutdown.store(true, Ordering::Relaxed);
        Ok(())
    }

    fn temporality(&self) -> Temporality {
        Temporality::Cumulative
    }
}

fn sanitize(name: &str) -> String {
    let mut output = String::with_capacity(name.len() + 1);
    if name.starts_with(|ch: char| ch.is_ascii_digit()) || name.is_empty() {
        output.push('_');
    }
    output.extend(
        name.chars()
            .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' }),
    );
    output
}

fn translate(metrics: &ResourceMetrics, external: &Labels) -> Vec<TimeSeries> {
    let resource = metrics.resource();
    let mut common = resource
        .iter()
        .filter_map(|(key, value)| label(key.as_str(), value))
        .collect::<Labels>();
    // Resolve sanitized-name collisions using the canonical deployment resource attributes.
    for (key, name) in [
        ("service.name", "service_name"),
        ("service.instance.id", "service_instance_id"),
        ("service.instance.id", "instance"),
    ] {
        if let Some(value) = resource.get(&opentelemetry::Key::new(key)) {
            common.insert(name.into(), value.as_str().into_owned());
        }
    }
    common.extend(external.clone());
    let mut series = Vec::new();
    for metric in metrics.scope_metrics().flat_map(ScopeMetrics::metrics) {
        let name = sanitize(metric.name());
        match metric.data() {
            AggregatedMetrics::F64(data) => {
                translate_data(data, &name, &common, &mut series, |n| n);
            }
            AggregatedMetrics::U64(data) => {
                translate_data(data, &name, &common, &mut series, to_sample);
            }
            AggregatedMetrics::I64(data) => {
                translate_data(data, &name, &common, &mut series, |n| {
                    #[allow(clippy::cast_precision_loss)]
                    // Remote Write Sample is a protobuf double.
                    let value = n as f64;
                    value
                });
            }
        }
    }
    series
}

fn label(key: &str, value: &Value) -> Option<(String, String)> {
    let name = sanitize(key);
    let value = value.as_str();
    (!value.is_empty() && !name.starts_with("__") && name != "le")
        .then(|| (name, value.into_owned()))
}

fn to_sample(value: u64) -> f64 {
    #[allow(clippy::cast_precision_loss)] // Remote Write Sample is a protobuf double.
    let sample = value as f64;
    sample
}

fn translate_data<T: Copy>(
    data: &MetricData<T>,
    name: &str,
    common: &Labels,
    out: &mut Vec<TimeSeries>,
    number: impl Fn(T) -> f64,
) {
    let labels = |attributes: &mut dyn Iterator<Item = &KeyValue>| {
        let mut labels = common.clone();
        labels.extend(attributes.filter_map(|kv| label(kv.key.as_str(), &kv.value)));
        labels
    };
    match data {
        MetricData::Gauge(gauge) => {
            for point in gauge.data_points() {
                out.push(sample(
                    name,
                    labels(&mut point.attributes()),
                    number(point.value()),
                    gauge.time(),
                ));
            }
        }
        MetricData::Sum(sum) => {
            let name = if sum.is_monotonic() && !name.ends_with("_total") {
                format!("{name}_total")
            } else {
                name.to_owned()
            };
            for point in sum.data_points() {
                out.push(sample(
                    &name,
                    labels(&mut point.attributes()),
                    number(point.value()),
                    sum.time(),
                ));
            }
        }
        MetricData::Histogram(histogram) => {
            let bucket = format!("{name}_bucket");
            let sum = format!("{name}_sum");
            let count = format!("{name}_count");
            for point in histogram.data_points() {
                let labels = labels(&mut point.attributes());
                let time = histogram.time();
                let mut cumulative = 0;
                for (bound, value) in point.bounds().zip(point.bucket_counts()) {
                    cumulative += value;
                    let mut labels = labels.clone();
                    labels.insert("le".into(), bound.to_string());
                    out.push(sample(&bucket, labels, to_sample(cumulative), time));
                }
                let mut infinity = labels.clone();
                infinity.insert("le".into(), "+Inf".into());
                out.push(sample(&bucket, infinity, to_sample(point.count()), time));
                out.push(sample(&sum, labels.clone(), number(point.sum()), time));
                out.push(sample(&count, labels, to_sample(point.count()), time));
            }
        }
        MetricData::ExponentialHistogram(_) => {} // OwlAuth only records explicit-bucket histograms.
    }
}

fn sample(name: &str, mut labels: Labels, value: f64, time: SystemTime) -> TimeSeries {
    labels.insert("__name__".into(), name.into());
    let timestamp = time.duration_since(UNIX_EPOCH).map_or(0, |time| {
        i64::try_from(time.as_millis()).unwrap_or(i64::MAX)
    });
    TimeSeries {
        labels: labels
            .into_iter()
            .map(|(name, value)| Label { name, value })
            .collect(),
        samples: vec![Sample { value, timestamp }],
    }
}
