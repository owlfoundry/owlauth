use std::{collections::BTreeMap, fmt, time::Duration};

use percent_encoding::percent_decode_str;
use reqwest::header::{HeaderName, HeaderValue};
use url::Url;
use zeroize::Zeroizing;

use crate::config::{ConfigError, bounded, duration_setting, invalid, parse};

const RESOURCE: &str = "OTEL_RESOURCE_ATTRIBUTES";
const EXTERNAL: &str = "OWLAUTH_METRICS_EXTERNAL_LABELS";
const EXPORTER: &str = "OTEL_METRICS_EXPORTER";
const OTLP_ENDPOINT: &str = "OTEL_EXPORTER_OTLP_ENDPOINT";
const OTLP_METRICS_ENDPOINT: &str = "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT";
const OTLP_HEADERS: &str = "OTEL_EXPORTER_OTLP_HEADERS";
const OTLP_METRICS_HEADERS: &str = "OTEL_EXPORTER_OTLP_METRICS_HEADERS";
const REMOTE_URL: &str = "OWLAUTH_METRICS_REMOTE_WRITE_URL";
const REMOTE_TOKEN: &str = "OWLAUTH_METRICS_REMOTE_WRITE_BEARER_TOKEN";

pub(crate) struct TelemetryConfig {
    pub(super) interval: Duration,
    pub(super) service_name: String,
    pub(super) resource_attributes: BTreeMap<String, String>,
    pub(super) external_labels: BTreeMap<String, String>,
    pub(super) otlp: Option<OtlpConfig>,
    pub(super) remote_write: Option<RemoteWriteConfig>,
}

impl fmt::Debug for TelemetryConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelemetryConfig")
            .field("otlp_enabled", &self.otlp.is_some())
            .field("remote_write_enabled", &self.remote_write.is_some())
            .field("interval", &self.interval)
            .finish_non_exhaustive()
    }
}

pub(super) struct OtlpConfig {
    pub(super) url: Url,
    pub(super) headers: BTreeMap<String, String>,
    pub(super) timeout: Duration,
}

pub(super) struct RemoteWriteConfig {
    pub(super) url: Url,
    pub(super) bearer: Option<Zeroizing<String>>,
    pub(super) max_samples: usize,
    pub(super) timeout: Duration,
}

impl TelemetryConfig {
    pub(crate) fn load(get: &impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let read = |key| get(key).filter(|value| !value.is_empty());
        let timed =
            |key, default, min, max| duration_setting(key, read(key).as_deref(), default, min, max);
        let disabled = get("OTEL_SDK_DISABLED")
            .map_or(Ok(false), |value| parse("OTEL_SDK_DISABLED", &value))?;
        let selected = get(EXPORTER);
        let (otlp, remote_write) = match selected.as_deref() {
            None => (
                read(OTLP_METRICS_ENDPOINT)
                    .or_else(|| read(OTLP_ENDPOINT))
                    .is_some(),
                read(REMOTE_URL).is_some(),
            ),
            Some(value) => match value
                .split(',')
                .map(str::trim)
                .collect::<Vec<_>>()
                .as_slice()
            {
                ["none"] => (false, false),
                ["otlp"] => (true, false),
                ["prometheus_remote_write"] => (false, true),
                ["otlp", "prometheus_remote_write"] | ["prometheus_remote_write", "otlp"] => {
                    (true, true)
                }
                _ => {
                    return Err(invalid(
                        EXPORTER,
                        "expected none, otlp, prometheus_remote_write, or both exporters",
                    ));
                }
            },
        };
        let interval = timed("OTEL_METRIC_EXPORT_INTERVAL", 30_000, 5_000, 300_000)?;
        let otlp_timeout = timed("OTEL_EXPORTER_OTLP_TIMEOUT", 10_000, 1_000, 60_000)?;
        let remote_timeout = timed(
            "OWLAUTH_METRICS_REMOTE_WRITE_TIMEOUT_MS",
            10_000,
            1_000,
            60_000,
        )?;
        let max_samples = bounded(
            "OWLAUTH_METRICS_REMOTE_WRITE_MAX_SAMPLES",
            read("OWLAUTH_METRICS_REMOTE_WRITE_MAX_SAMPLES").as_deref(),
            500,
            10,
            10_000,
        )? as usize;

        let otlp = (otlp && !disabled)
            .then(|| OtlpConfig::load(&read, otlp_timeout))
            .transpose()?;
        let remote_write = (remote_write && !disabled)
            .then(|| RemoteWriteConfig::load(&read, max_samples, remote_timeout))
            .transpose()?;
        Ok(Self {
            interval,
            service_name: read("OTEL_SERVICE_NAME").unwrap_or_else(|| "owlauth-server".into()),
            resource_attributes: pairs(RESOURCE, read(RESOURCE).as_deref(), true)?,
            external_labels: pairs(EXTERNAL, read(EXTERNAL).as_deref(), false)?,
            otlp,
            remote_write,
        })
    }
}

impl OtlpConfig {
    fn load(
        read: &impl Fn(&'static str) -> Option<String>,
        timeout: Duration,
    ) -> Result<Self, ConfigError> {
        let url = if let Some(value) = read(OTLP_METRICS_ENDPOINT) {
            endpoint(OTLP_METRICS_ENDPOINT, &value)?
        } else {
            let mut url = endpoint(
                OTLP_ENDPOINT,
                &read(OTLP_ENDPOINT).unwrap_or_else(|| "http://localhost:4318".into()),
            )?;
            url.path_segments_mut()
                .expect("HTTP URL has a host")
                .pop_if_empty()
                .extend(["v1", "metrics"]);
            url
        };
        let (key, headers) = read(OTLP_METRICS_HEADERS).map_or_else(
            || (OTLP_HEADERS, read(OTLP_HEADERS)),
            |value| (OTLP_METRICS_HEADERS, Some(value)),
        );
        let headers = pairs(key, headers.as_deref(), true)?;
        if headers.iter().any(|(name, value)| {
            HeaderName::from_bytes(name.as_bytes()).is_err()
                || HeaderValue::from_str(value).is_err()
        }) {
            return Err(invalid(key, "invalid HTTP headers"));
        }
        Ok(Self {
            url,
            headers,
            timeout,
        })
    }
}

impl RemoteWriteConfig {
    fn load(
        read: &impl Fn(&'static str) -> Option<String>,
        max_samples: usize,
        timeout: Duration,
    ) -> Result<Self, ConfigError> {
        let url = endpoint(
            REMOTE_URL,
            &read(REMOTE_URL).ok_or(invalid(REMOTE_URL, "required for prometheus_remote_write"))?,
        )?;
        let bearer = read(REMOTE_TOKEN).map(Zeroizing::new);
        if bearer
            .as_ref()
            .is_some_and(|token| token.bytes().any(|byte| !byte.is_ascii_graphic()))
        {
            return Err(invalid(REMOTE_TOKEN, "invalid Bearer token"));
        }
        Ok(Self {
            url,
            bearer,
            max_samples,
            timeout,
        })
    }
}

fn endpoint(key: &'static str, value: &str) -> Result<Url, ConfigError> {
    let url: Url = parse(key, value)?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid(
            key,
            "expected an HTTP(S) URL without userinfo or fragment",
        ));
    }
    Ok(url)
}

fn pairs(
    env: &'static str,
    input: Option<&str>,
    decode: bool,
) -> Result<BTreeMap<String, String>, ConfigError> {
    let err = || invalid(env, "expected comma-separated key=value pairs");
    input
        .unwrap_or_default()
        .split_terminator(',')
        .map(|entry| {
            let (key, value) = entry.split_once('=').ok_or_else(err)?;
            let key = key.trim();
            if key.is_empty() {
                return Err(err());
            }
            let value = value.trim();
            let value = if decode {
                percent_decode_str(value)
                    .decode_utf8()
                    .map_err(|_| err())?
                    .into_owned()
            } else {
                value.to_owned()
            };
            Ok((key.into(), value))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(values: &[(&str, &str)]) -> Result<TelemetryConfig, ConfigError> {
        TelemetryConfig::load(&|key| {
            values
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, value)| (*value).into())
        })
    }

    #[test]
    fn opt_in_precedence_and_defaults() {
        let off = load(&[]).unwrap();
        assert!(off.otlp.is_none() && off.remote_write.is_none());
        assert_eq!(off.interval, Duration::from_secs(30));
        assert_eq!(off.service_name, "owlauth-server");

        let remote = [(REMOTE_URL, "https://prometheus.example.com/api/v1/write")];
        let config = load(&remote).unwrap();
        assert!(config.otlp.is_none());
        let rw = config.remote_write.unwrap();
        assert_eq!(rw.max_samples, 500);
        assert_eq!(rw.timeout, Duration::from_secs(10));

        let config = load(&[(OTLP_ENDPOINT, "http://otel-collector:4318/prefix/")]).unwrap();
        assert!(config.remote_write.is_none());
        assert_eq!(
            config.otlp.unwrap().url.as_str(),
            "http://otel-collector:4318/prefix/v1/metrics"
        );

        let config = load(&[
            remote[0],
            (EXPORTER, "otlp, prometheus_remote_write"),
            (OTLP_ENDPOINT, "http://otel-collector:4318/prefix/"),
            (OTLP_METRICS_ENDPOINT, "http://otel-collector:4318/custom"),
            (OTLP_HEADERS, "x-test=ignored"),
            (OTLP_METRICS_HEADERS, "x-test=one%2Ctwo%3Dthree"),
            ("OTEL_EXPORTER_OTLP_TIMEOUT", "1000"),
            ("OTEL_RESOURCE_ATTRIBUTES", "description=one%2Ctwo"),
        ])
        .unwrap();
        assert!(config.remote_write.is_some());
        assert_eq!(config.resource_attributes["description"], "one,two");
        let otlp = config.otlp.unwrap();
        assert_eq!(otlp.url.path(), "/custom");
        assert_eq!(otlp.headers["x-test"], "one,two=three");
        assert_eq!(otlp.timeout, Duration::from_secs(1));

        for flag in [(EXPORTER, "none"), ("OTEL_SDK_DISABLED", "true")] {
            let config = load(&[
                flag,
                remote[0],
                (OTLP_ENDPOINT, "http://otel-collector:4318"),
            ])
            .unwrap();
            assert!(config.otlp.is_none() && config.remote_write.is_none());
        }
        assert_eq!(
            load(&[(EXPORTER, "otlp")])
                .unwrap()
                .otlp
                .unwrap()
                .url
                .path(),
            "/v1/metrics"
        );
    }

    #[test]
    fn rejects_invalid_values_without_quoting_input() {
        for (bad_key, value) in [
            (EXPORTER, "none,otlp"),
            (EXPORTER, "otlp,otlp"),
            (EXPORTER, "prometheus_remote_write"),
            ("OTEL_SDK_DISABLED", "TRUE"),
            ("OTEL_METRIC_EXPORT_INTERVAL", "4999"),
            ("OTEL_METRIC_EXPORT_INTERVAL", "300001"),
            ("OTEL_EXPORTER_OTLP_TIMEOUT", "999"),
            ("OTEL_EXPORTER_OTLP_TIMEOUT", "60001"),
            ("OWLAUTH_METRICS_REMOTE_WRITE_MAX_SAMPLES", "9"),
            ("OWLAUTH_METRICS_REMOTE_WRITE_MAX_SAMPLES", "10001"),
            ("OWLAUTH_METRICS_REMOTE_WRITE_TIMEOUT_MS", "999"),
            ("OWLAUTH_METRICS_REMOTE_WRITE_TIMEOUT_MS", "60001"),
            (
                REMOTE_URL,
                "https://sensitive-marker@prometheus.example.com",
            ),
            (OTLP_ENDPOINT, "ftp://sensitive-marker.example.com"),
            ("OTEL_RESOURCE_ATTRIBUTES", "sensitive-marker"),
            ("OWLAUTH_METRICS_EXTERNAL_LABELS", "=sensitive-marker"),
        ] {
            let error = load(&[(bad_key, value)]).unwrap_err();
            for message in [error.to_string(), format!("{error:?}")] {
                assert!(!message.contains("sensitive-marker"));
                assert!(message.contains(if value == "prometheus_remote_write" {
                    REMOTE_URL
                } else {
                    bad_key
                }));
            }
        }
        let url = (
            REMOTE_URL,
            "https://prometheus.example.com/write?key=sensitive-marker",
        );
        let config = load(&[
            url,
            (REMOTE_TOKEN, "sensitive-marker"),
            (OTLP_ENDPOINT, "http://otel-collector:4318"),
            (OTLP_HEADERS, "authorization=sensitive-marker"),
        ])
        .unwrap();
        assert!(!format!("{config:?}").contains("sensitive-marker"));
        assert!(
            !load(&[url, (REMOTE_TOKEN, "sensitive-marker\n")])
                .unwrap_err()
                .to_string()
                .contains("sensitive-marker")
        );
        assert!(
            !load(&[
                (OTLP_ENDPOINT, "http://otel-collector:4318"),
                (OTLP_HEADERS, "authorization=sensitive-marker%0A")
            ])
            .unwrap_err()
            .to_string()
            .contains("sensitive-marker")
        );
    }
}
