# OwlAuth Overview for Grafana

Import [`owlauth-overview.json`](owlauth-overview.json) in **Dashboards → New → Import**, then choose the Prometheus datasource from the dashboard's **Data source** selector. The dashboard uses built-in Grafana 11–13 panels and their classic JSON format. Choose **All** for **Source** to include series without a `source` label. Set the datasource's scrape interval to the metric export interval (30s by default) so Grafana computes a suitable rate window for pushed samples.

## OTLP/HTTP

Send `http/protobuf` metrics to an OpenTelemetry Collector or a direct OTLP receiver. The Collector needs an OTLP HTTP metrics pipeline to a Prometheus-compatible backend; forward cumulative metrics and preserve the explicit histogram buckets. For example:

```sh
export OTEL_METRICS_EXPORTER=otlp
export OTEL_EXPORTER_OTLP_METRICS_ENDPOINT=http://otel-collector:4318/v1/metrics
export OTEL_RESOURCE_ATTRIBUTES=source=example-region
```

With direct Prometheus ingestion, start Prometheus with `--web.enable-otlp-receiver` and set `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` to `https://prometheus.example.com/api/v1/otlp/v1/metrics`. Use Prometheus's standard suffix-adding translation and promote the dashboard's resource attributes into series labels:

```yaml
otlp:
  translation_strategy: UnderscoreEscapingWithSuffixes
  promote_resource_attributes: [deployment_id, source]
```

If your Collector converts OTLP to Prometheus instead, configure that conversion to preserve the same labels and add `_total` to cumulative monotonic sums. Keep duration metrics in seconds, with one `_seconds` suffix. `deployment_id` comes from OwlAuth's deployment configuration. `source` is optional.

## Prometheus Remote Write

Use a Prometheus-compatible receiver that accepts Remote Write 1.0. With Prometheus itself, start the server with `--web.enable-remote-write-receiver`. Put authentication and TLS in front of production write receivers and supply any required bearer through your secret manager.

```sh
export OTEL_METRICS_EXPORTER=prometheus_remote_write
export OWLAUTH_METRICS_REMOTE_WRITE_URL=https://prometheus.example.com/api/v1/write
export OWLAUTH_METRICS_EXTERNAL_LABELS=source=example-region
```

Remote Write attaches deployment and resource labels directly to each time series. Point Grafana at the receiver's **query** URL, not its write endpoint. Use distinct backends for dual export or query only one ingestion path: combining both in the same dashboard aggregates both copies. See the [server metrics reference](../../crates/owlauth-server/README.md#metrics) for settings and the metric catalog.

Rate and increase queries are based on successive samples. Prefer the Control prune endpoint on a long-running process for continuous retention graphs; a standalone prune command emits final cumulative values, which may not provide enough points for those queries. In dual mode the next collection waits for both sends to finish. Keep receiver timeouts at or below the export interval when you need regular samples during a receiver outage. Cumulative time series stay distinct across serving replicas and restarts; configure scrape/export and backend staleness accordingly when reading the active-instance cards.
