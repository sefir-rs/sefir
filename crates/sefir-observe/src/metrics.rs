//! Lightweight Prometheus metrics with a request middleware.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::header;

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

#[derive(Debug, Default)]
struct Inner {
    requests: Mutex<BTreeMap<(String, u16), RequestStats>>,
    custom: Mutex<BTreeMap<CustomKey, CustomMetric>>,
    in_flight: AtomicU64,
}

/// Prometheus-compatible metrics registry.
///
/// Clones share the same counters. Register it on an `App` with
/// `App::observe(...)` (available through the facade's `observe` feature) or
/// wrap any Axum router with
/// `axum::middleware::from_fn_with_state(metrics.clone(), sefir_observe::middleware)`.
#[derive(Debug, Clone, Default)]
pub struct Metrics {
    inner: Arc<Inner>,
}

impl Metrics {
    /// Creates an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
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
            .map(|(key, value)| (sanitize_label_name(key), (*value).to_owned()))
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
}
