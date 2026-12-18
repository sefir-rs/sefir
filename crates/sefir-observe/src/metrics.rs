//! Lightweight Prometheus metrics with a request middleware.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::header;

const DEFAULT_MAX_CUSTOM_SERIES: usize = 10_000;
const MAX_LABELS_PER_METRIC: usize = 16;
const MAX_LABEL_VALUE_CHARS: usize = 256;

const BUCKETS: [f64; 12] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];
const BUCKET_LABELS: [&str; 12] = [
    "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5", "10", "30",
];

#[derive(Debug, Clone, Default)]
struct RequestStats {
    count: u64,
    duration_sum: f64,
    buckets: [u64; BUCKETS.len()],
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CustomKey {
    name: String,
    labels: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CustomKind {
    Counter,
    Gauge,
}

#[derive(Debug, Clone)]
struct CustomMetric {
    kind: CustomKind,
    value: i64,
}

#[derive(Debug)]
struct Inner {
    requests: Mutex<BTreeMap<(String, u16), RequestStats>>,
    custom: Mutex<BTreeMap<CustomKey, CustomMetric>>,
    in_flight: AtomicU64,
    max_custom_series: usize,
    dropped_custom: AtomicU64,
    start_time_nanos: u64,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

/// Prometheus-compatible metrics registry.
///
/// Clones share the same counters. Register it on an `App` with
/// `App::observe(...)` (available through the facade's `observe` feature) or
/// wrap any Axum router with
/// `axum::middleware::from_fn_with_state(metrics.clone(), sefir_observe::middleware)`.
#[derive(Debug, Clone)]
pub struct Metrics {
    inner: Arc<Inner>,
}

impl Metrics {
    /// Creates an empty registry with a 10,000 custom-series cardinality cap.
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_custom_series(DEFAULT_MAX_CUSTOM_SERIES)
    }

    /// Creates an empty registry with an explicit custom-series cap.
    ///
    /// Once the cap is reached, new label combinations are dropped and counted
    /// in the exported `dropped_custom_series` counter instead of growing
    /// memory without bound.
    #[must_use]
    pub fn with_max_custom_series(max_custom_series: usize) -> Self {
        Self {
            inner: Arc::new(Inner {
                requests: Mutex::new(BTreeMap::new()),
                custom: Mutex::new(BTreeMap::new()),
                in_flight: AtomicU64::new(0),
                max_custom_series,
                dropped_custom: AtomicU64::new(0),
                start_time_nanos: now_unix_nanos(),
            }),
        }
    }

    /// Returns the number of distinct custom metric series currently stored.
    #[must_use]
    pub fn custom_series_count(&self) -> usize {
        self.inner
            .custom
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    /// Returns how many custom series were dropped after hitting the cap.
    #[must_use]
    pub fn dropped_custom_series(&self) -> u64 {
        self.inner.dropped_custom.load(Ordering::Relaxed)
    }

    /// Increments an application counter by `delta`.
    ///
    /// Names are sanitized to Prometheus metric-name rules (`[a-zA-Z0-9_:]`).
    /// Label names and values have `\`, `"` and newlines escaped on output.
    pub fn increment_counter(&self, name: &str, labels: &[(&str, &str)], delta: u64) {
        let delta = i64::try_from(delta).unwrap_or(i64::MAX);
        self.update_custom(name, labels, CustomKind::Counter, |value| {
            *value = value.saturating_add(delta);
        });
    }

    /// Sets an application gauge.
    pub fn set_gauge(&self, name: &str, labels: &[(&str, &str)], value: i64) {
        self.update_custom(name, labels, CustomKind::Gauge, |slot| {
            *slot = value;
        });
    }

    fn update_custom(
        &self,
        name: &str,
        labels: &[(&str, &str)],
        kind: CustomKind,
        update: impl FnOnce(&mut i64),
    ) {
        let name = sanitize_metric_name(name);
        let mut labels: Vec<(String, String)> = labels
            .iter()
            .take(MAX_LABELS_PER_METRIC)
            .map(|(key, value)| {
                let value: String = value.chars().take(MAX_LABEL_VALUE_CHARS).collect();
                (sanitize_label_name(key), value)
            })
            .collect();
        labels.sort();
        labels.dedup_by(|left, right| left.0 == right.0);
        let key = CustomKey { name, labels };
        let mut custom = self
            .inner
            .custom
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match custom.get_mut(&key) {
            Some(metric) if metric.kind == kind => update(&mut metric.value),
            Some(_) => {
                tracing::warn!(name = %key.name, "ignoring metric type change for existing name");
            }
            None => {
                if custom.len() >= self.inner.max_custom_series {
                    let dropped = self
                        .inner
                        .dropped_custom
                        .fetch_add(1, Ordering::Relaxed)
                        .saturating_add(1);
                    if dropped == 1 || dropped.is_multiple_of(1000) {
                        tracing::warn!(
                            metric = %key.name,
                            dropped,
                            max_custom_series = self.inner.max_custom_series,
                            "custom metric cardinality cap reached; dropping new series"
                        );
                    }
                    return;
                }
                let mut value = 0_i64;
                update(&mut value);
                custom.insert(key, CustomMetric { kind, value });
            }
        }
    }

    /// Records one completed HTTP request.
    pub fn record_request(&self, method: &str, status: u16, duration: Duration) {
        let seconds = duration.as_secs_f64();
        let mut requests = self
            .inner
            .requests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let stats = requests.entry((method.to_owned(), status)).or_default();
        stats.count = stats.count.saturating_add(1);
        stats.duration_sum += seconds;
        for (index, bound) in BUCKETS.iter().enumerate() {
            if seconds <= *bound {
                stats.buckets[index] = stats.buckets[index].saturating_add(1);
            }
        }
    }

    /// Returns the number of requests currently being processed.
    #[must_use]
    pub fn in_flight(&self) -> u64 {
        self.inner.in_flight.load(Ordering::Relaxed)
    }

    /// Renders all metrics in the Prometheus text exposition format version
    /// 0.0.4.
    #[must_use]
    pub fn prometheus_text(&self) -> String {
        let mut out = String::new();
        let in_flight = self.inner.in_flight.load(Ordering::Relaxed);
        out.push_str("# HELP sefir_http_requests_in_flight Requests currently being processed.\n");
        out.push_str("# TYPE sefir_http_requests_in_flight gauge\n");
        let _ = writeln!(out, "sefir_http_requests_in_flight {in_flight}");
        let dropped = self.inner.dropped_custom.load(Ordering::Relaxed);
        out.push_str("# HELP sefir_metrics_custom_series_dropped_total Custom metric series dropped after reaching the cardinality cap.\n");
        out.push_str("# TYPE sefir_metrics_custom_series_dropped_total counter\n");
        let _ = writeln!(out, "sefir_metrics_custom_series_dropped_total {dropped}");

        out.push_str("# HELP sefir_http_requests_total Total HTTP requests processed.\n");
        out.push_str("# TYPE sefir_http_requests_total counter\n");
        out.push_str(
            "# HELP sefir_http_request_duration_seconds HTTP request latency in seconds.\n",
        );
        out.push_str("# TYPE sefir_http_request_duration_seconds histogram\n");
        {
            let requests = self
                .inner
                .requests
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for ((method, status), stats) in requests.iter() {
                let labels = format!("method=\"{}\",status=\"{}\"", escape_label(method), status);
                let _ = writeln!(out, "sefir_http_requests_total{{{labels}}} {}", stats.count);
                for (index, bound) in BUCKET_LABELS.iter().enumerate() {
                    let _ = writeln!(
                        out,
                        "sefir_http_request_duration_seconds_bucket{{{labels},le=\"{bound}\"}} {}",
                        stats.buckets[index]
                    );
                }
                let _ = writeln!(
                    out,
                    "sefir_http_request_duration_seconds_bucket{{{labels},le=\"+Inf\"}} {}",
                    stats.count
                );
                let _ = writeln!(
                    out,
                    "sefir_http_request_duration_seconds_sum{{{labels}}} {:.6}",
                    stats.duration_sum
                );
                let _ = writeln!(
                    out,
                    "sefir_http_request_duration_seconds_count{{{labels}}} {}",
                    stats.count
                );
            }
        }

        let custom = self
            .inner
            .custom
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut emitted_types: BTreeMap<String, CustomKind> = BTreeMap::new();
        for (key, metric) in custom.iter() {
            if emitted_types.get(&key.name) != Some(&metric.kind) {
                let kind = match metric.kind {
                    CustomKind::Counter => "counter",
                    CustomKind::Gauge => "gauge",
                };
                let _ = writeln!(out, "# TYPE {} {kind}", key.name);
                emitted_types.insert(key.name.clone(), metric.kind);
            }
            if key.labels.is_empty() {
                let _ = writeln!(out, "{} {}", key.name, metric.value);
            } else {
                let labels = key
                    .labels
                    .iter()
                    .map(|(name, value)| format!("{name}=\"{}\"", escape_label(value)))
                    .collect::<Vec<_>>()
                    .join(",");
                let _ = writeln!(out, "{}{{{labels}}} {}", key.name, metric.value);
            }
        }
        out
    }

    /// Renders metrics in OTLP/HTTP JSON (`ExportMetricsServiceRequest`)
    /// form for [`crate::otel`] exporters.
    ///
    /// Timestamps are Unix nanoseconds; counts and int64 values use proto3
    /// JSON string encoding. The resource carries `service.name`.
    #[must_use]
    pub fn otlp_json(&self, service_name: &str) -> Value {
        let now = now_unix_nanos().to_string();
        let start = self.inner.start_time_nanos.to_string();
        let mut metric_values: Vec<Value> = Vec::new();

        // HTTP request counters and latency histograms.
        {
            let requests = self
                .inner
                .requests
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut count_points = Vec::new();
            let mut histogram_points = Vec::new();
            for ((method, status), stats) in requests.iter() {
                let attributes = json!([
                    { "key": "http.request.method", "value": { "stringValue": method } },
                    { "key": "http.response.status_code", "value": { "intValue": status.to_string() } }
                ]);
                count_points.push(json!({
                    "attributes": attributes,
                    "startTimeUnixNano": start,
                    "timeUnixNano": now,
                    "asInt": stats.count.to_string()
                }));
                let mut bucket_counts = Vec::with_capacity(BUCKETS.len() + 1);
                let mut previous = 0_u64;
                for cumulative in stats.buckets {
                    bucket_counts.push(cumulative.saturating_sub(previous).to_string());
                    previous = cumulative;
                }
                bucket_counts.push(stats.count.saturating_sub(previous).to_string());
                histogram_points.push(json!({
                    "attributes": attributes,
                    "startTimeUnixNano": start,
                    "timeUnixNano": now,
                    "count": stats.count.to_string(),
                    "sum": stats.duration_sum,
                    "bucketCounts": bucket_counts,
                    "explicitBounds": BUCKETS,
                    "min": 0.0,
                    "max": 0.0
                }));
            }
            if !count_points.is_empty() {
                metric_values.push(json!({
                    "name": "sefir.http.requests",
                    "unit": "1",
                    "sum": {
                        "dataPoints": count_points,
                        "aggregationTemporality": 2,
                        "isMonotonic": true
                    }
                }));
                metric_values.push(json!({
                    "name": "sefir.http.request.duration",
                    "unit": "s",
                    "histogram": {
                        "dataPoints": histogram_points,
                        "aggregationTemporality": 2
                    }
                }));
            }
        }
        let in_flight = self.inner.in_flight.load(Ordering::Relaxed);
        metric_values.push(json!({
            "name": "sefir.http.requests.in_flight",
            "unit": "1",
            "gauge": {
                "dataPoints": [{
                    "startTimeUnixNano": start,
                    "timeUnixNano": now,
                    "asInt": in_flight.to_string()
                }]
            }
        }));

        // Custom counters/gauges grouped by metric name.
        {
            let custom = self
                .inner
                .custom
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut grouped: BTreeMap<String, (CustomKind, Vec<Value>)> = BTreeMap::new();
            for (key, metric) in custom.iter() {
                let attributes: Vec<Value> = key
                    .labels
                    .iter()
                    .map(|(name, value)| json!({ "key": name, "value": { "stringValue": value } }))
                    .collect();
                let point = json!({
                    "attributes": attributes,
                    "startTimeUnixNano": start,
                    "timeUnixNano": now,
                    "asInt": metric.value.to_string()
                });
                grouped
                    .entry(key.name.clone())
                    .or_insert_with(|| (metric.kind, Vec::new()))
                    .1
                    .push(point);
            }
            for (name, (kind, points)) in grouped {
                let body = match kind {
                    CustomKind::Counter => json!({
                        "dataPoints": points,
                        "aggregationTemporality": 2,
                        "isMonotonic": true
                    }),
                    CustomKind::Gauge => json!({ "dataPoints": points }),
                };
                let metric = match kind {
                    CustomKind::Counter => json!({ "name": name, "unit": "1", "sum": body }),
                    CustomKind::Gauge => json!({ "name": name, "unit": "1", "gauge": body }),
                };
                metric_values.push(metric);
            }
        }

        json!({
            "resourceMetrics": [{
                "resource": {
                    "attributes": [
                        { "key": "service.name", "value": { "stringValue": service_name } }
                    ]
                },
                "scopeMetrics": [{
                    "scope": { "name": "sefir", "version": env!("CARGO_PKG_VERSION") },
                    "metrics": metric_values
                }]
            }]
        })
    }
}

fn now_unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(u128::from(u64::MAX)) as u64
}

fn sanitize_metric_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len().max(1));
    for (index, ch) in name.chars().enumerate() {
        let valid = ch.is_ascii_alphanumeric() || ch == '_' || ch == ':';
        if valid && !(index == 0 && ch.is_ascii_digit()) {
            out.push(ch);
        } else if index == 0 && ch.is_ascii_digit() {
            out.push('_');
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push('_');
    }
    out
}

fn sanitize_label_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len().max(1));
    for (index, ch) in name.chars().enumerate() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            if index == 0 && ch.is_ascii_digit() {
                out.push('_');
            }
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push('_');
    }
    out
}

fn escape_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            ch => out.push(ch),
        }
    }
    out
}

struct InFlightGuard(Metrics);

impl InFlightGuard {
    fn new(metrics: Metrics) -> Self {
        metrics.inner.in_flight.fetch_add(1, Ordering::Relaxed);
        Self(metrics)
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.inner.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Axum middleware that counts in-flight, total, and duration metrics for
/// every request.
///
/// Apply with
/// `axum::middleware::from_fn_with_state(metrics.clone(), sefir_observe::middleware)`.
pub async fn middleware(State(metrics): State<Metrics>, request: Request, next: Next) -> Response {
    let method = request.method().as_str().to_owned();
    let start = Instant::now();
    let _guard = InFlightGuard::new(metrics.clone());
    let response = next.run(request).await;
    metrics.record_request(&method, response.status().as_u16(), start.elapsed());
    response
}

/// Returns the Prometheus text exposition for `metrics`.
pub fn prometheus_response(metrics: &Metrics) -> Response {
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        metrics.prometheus_text(),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_prometheus_text_for_requests_and_custom_metrics() {
        let metrics = Metrics::new();
        metrics.record_request("GET", 200, Duration::from_millis(12));
        metrics.record_request("GET", 200, Duration::from_millis(200));
        metrics.record_request("POST", 500, Duration::from_secs(4));
        metrics.increment_counter("signup_total", &[("plan", "pro \"x\"")], 2);
        metrics.set_gauge("queue_depth", &[], 7);

        let text = metrics.prometheus_text();
        assert!(text.contains("# TYPE sefir_http_requests_total counter"));
        assert!(text.contains("sefir_http_requests_total{method=\"GET\",status=\"200\"} 2"));
        assert!(text.contains(
            "sefir_http_request_duration_seconds_bucket{method=\"GET\",status=\"200\",le=\"0.01\"} 0"
        ));
        assert!(text.contains(
            "sefir_http_request_duration_seconds_bucket{method=\"GET\",status=\"200\",le=\"0.025\"} 1"
        ));
        assert!(text.contains(
            "sefir_http_request_duration_seconds_bucket{method=\"GET\",status=\"200\",le=\"+Inf\"} 2"
        ));
        assert!(text.contains(
            "sefir_http_request_duration_seconds_count{method=\"POST\",status=\"500\"} 1"
        ));
        assert!(text.contains("signup_total{plan=\"pro \\\"x\\\"\"} 2"));
        assert!(text.contains("queue_depth 7"));
        assert!(text.contains("# TYPE signup_total counter"));
        assert!(text.contains("# TYPE queue_depth gauge"));
    }

    #[test]
    fn sanitizes_invalid_metric_and_label_names() {
        let metrics = Metrics::new();
        metrics.increment_counter("9 bad-name!", &[("label-x", "v")], 1);
        let text = metrics.prometheus_text();
        assert!(text.contains("_9_bad_name_"));
        assert!(text.contains("label_x=\"v\""));
    }

    #[test]
    fn custom_metric_cardinality_is_bounded_and_counted() {
        let metrics = Metrics::with_max_custom_series(2);
        metrics.increment_counter("events", &[("kind", "a")], 1);
        metrics.increment_counter("events", &[("kind", "b")], 1);
        metrics.increment_counter("events", &[("kind", "c")], 1);
        assert_eq!(metrics.custom_series_count(), 2);
        assert_eq!(metrics.dropped_custom_series(), 1);
        assert!(
            metrics
                .prometheus_text()
                .contains("sefir_metrics_custom_series_dropped_total 1")
        );
        // Existing series still update after the cap is hit.
        metrics.increment_counter("events", &[("kind", "a")], 4);
        let text = metrics.prometheus_text();
        assert!(text.contains("events{kind=\"a\"} 5"));
        assert!(!text.contains("kind=\"c\""));

        // Excess labels are truncated to 16 and long values to 256 chars.
        let many_labels: Vec<(&str, &str)> = (0..20)
            .map(|index| (format!("k{index}"), "v"))
            .collect::<Vec<_>>()
            .leak()
            .iter()
            .map(|(k, v)| (k.as_str(), *v))
            .collect();
        let long = "x".repeat(400);
        let metrics = Metrics::with_max_custom_series(10);
        metrics.set_gauge("labels", &[("big", &long)], 1);
        metrics.set_gauge("labels", &[("big", &long)], 1);
        metrics.increment_counter("many", &many_labels, 1);
        let key_labels = metrics
            .inner
            .custom
            .lock()
            .expect("lock")
            .keys()
            .map(|key| key.labels.len())
            .collect::<Vec<_>>();
        assert!(key_labels.contains(&16));
        let text = metrics.prometheus_text();
        assert!(text.contains(&"x".repeat(256)));
        assert!(!text.contains(&"x".repeat(257)));
    }

    #[test]
    fn otlp_json_encodes_resource_requests_histograms_and_custom_metrics() {
        let metrics = Metrics::new();
        metrics.record_request("GET", 200, Duration::from_millis(12));
        metrics.record_request("GET", 200, Duration::from_millis(200));
        metrics.increment_counter("signup_total", &[("plan", "pro")], 2);
        metrics.set_gauge("queue_depth", &[], 7);
        let body = metrics.otlp_json("checkout-api");
        assert_eq!(
            body["resourceMetrics"][0]["resource"]["attributes"][0]["value"]["stringValue"],
            "checkout-api"
        );
        let metrics_json = body["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
            .as_array()
            .expect("metrics");
        let requests = metrics_json
            .iter()
            .find(|metric| metric["name"] == "sefir.http.requests")
            .expect("requests");
        let points = requests["sum"]["dataPoints"].as_array().expect("points");
        assert_eq!(points.len(), 1);
        assert_eq!(points[0]["asInt"], "2");
        assert_eq!(points[0]["attributes"][0]["value"]["stringValue"], "GET");
        let duration = metrics_json
            .iter()
            .find(|metric| metric["name"] == "sefir.http.request.duration")
            .expect("duration");
        let histogram = &duration["histogram"]["dataPoints"][0];
        assert_eq!(histogram["count"], "2");
        let buckets = histogram["bucketCounts"].as_array().expect("buckets");
        assert_eq!(buckets.len(), BUCKETS.len() + 1);
        let sum: u64 = buckets
            .iter()
            .filter_map(|value| value.as_str().and_then(|v| v.parse::<u64>().ok()))
            .sum();
        assert_eq!(sum, 2);
        assert!(
            metrics_json
                .iter()
                .any(|metric| metric["name"] == "signup_total"
                    && metric["sum"]["isMonotonic"] == true)
        );
        assert!(
            metrics_json
                .iter()
                .any(|metric| metric["name"] == "queue_depth"
                    && metric["gauge"]["dataPoints"][0]["asInt"] == "7")
        );
    }
}
