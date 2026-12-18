//! Optional OpenTelemetry OTLP/HTTP JSON metrics and tracing export plus W3C
//! trace-context propagation.
//!
//! Enable the `otel` feature (facade feature `otel`, implies `observe`) to use
//! [`OtelConfig`], [`OtelExporter`], [`TraceContext`], and
//! `otel_trace_middleware`. Metrics are exported on a periodic background task
//! to `<endpoint>/v1/metrics`; completed request spans are buffered in a
//! bounded ring and exported to `<endpoint>/v1/traces`. Both payloads are
//! standard OTLP/HTTP JSON (`ExportMetricsServiceRequest` /
//! `ExportTraceServiceRequest`).
//!
//! Incoming W3C `traceparent` headers are parsed, invalid/missing headers get a
//! new random trace, the request gets a new child span id, the tracing span is
//! instrumented with ids, and the response carries the resulting
//! `traceparent`. Logs redaction guidance: never log raw authorization headers,
//! cookies, tokens, or request bodies; span attributes here contain only HTTP
//! method and status code.

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;
use http::header::{self, HeaderMap, HeaderValue};
use sefir_core::ConfigError;
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::Instrument;

use crate::metrics::Metrics;

const DEFAULT_SERVICE_NAME: &str = "sefir";
const DEFAULT_EXPORT_INTERVAL: Duration = Duration::from_secs(15);
const DEFAULT_EXPORT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_MAX_BUFFERED_SPANS: usize = 2_048;

/// Configuration for the optional OTLP/HTTP JSON exporter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtelConfig {
    /// Base OTLP/HTTP endpoint (for example `http://127.0.0.1:4318`); the
    /// exporter appends `/v1/metrics` and `/v1/traces`.
    pub endpoint: String,
    /// `service.name` resource attribute.
    pub service_name: String,
    /// How often the background task exports metrics and buffered spans.
    pub export_interval: Duration,
    /// Per-request HTTP timeout for OTLP posts.
    pub timeout: Duration,
}

impl OtelConfig {
    /// Creates a configuration with default service name, 15s interval, and
    /// 10s timeout.
    #[must_use]
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            service_name: DEFAULT_SERVICE_NAME.to_owned(),
            export_interval: DEFAULT_EXPORT_INTERVAL,
            timeout: DEFAULT_EXPORT_TIMEOUT,
        }
    }

    /// Sets the `service.name` resource attribute.
    #[must_use]
    pub fn service_name(mut self, name: impl Into<String>) -> Self {
        self.service_name = name.into();
        self
    }

    /// Sets the export interval (must be positive).
    #[must_use]
    pub fn export_interval(mut self, interval: Duration) -> Self {
        self.export_interval = interval;
        self
    }

    /// Sets the per-request HTTP timeout (must be positive).
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Validates endpoint URL, service name, interval, and timeout.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when a field is invalid.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let endpoint = self.endpoint.trim();
        if endpoint.is_empty() {
            return Err(ConfigError::new("OTEL endpoint must not be empty"));
        }
        let url = reqwest::Url::parse(endpoint)
            .map_err(|_| ConfigError::new("OTEL endpoint must be a valid URL"))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(ConfigError::new("OTEL endpoint must use http or https"));
        }
        if url.host_str().is_none() {
            return Err(ConfigError::new("OTEL endpoint must include a host"));
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(ConfigError::new(
                "OTEL endpoint must not include a query string or fragment",
            ));
        }
        if self.service_name.trim().is_empty() || self.service_name.len() > 128 {
            return Err(ConfigError::new("OTEL service_name must be 1..=128 bytes"));
        }
        if self.export_interval.is_zero() {
            return Err(ConfigError::new("OTEL export_interval must be positive"));
        }
        if self.timeout.is_zero() {
            return Err(ConfigError::new("OTEL timeout must be positive"));
        }
        Ok(())
    }

    fn base_endpoint(&self) -> &str {
        self.endpoint.trim().trim_end_matches('/')
    }
}

/// Error from one OTLP export attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OtelError {
    /// Configuration was invalid.
    Config(String),
    /// HTTP transport error (connection, TLS, timeout).
    Http(String),
    /// Collector returned a non-success HTTP status.
    Status {
        /// OTLP path that failed (`/v1/metrics` or `/v1/traces`).
        path: &'static str,
        /// HTTP status returned by the collector.
        status: u16,
    },
}

impl fmt::Display for OtelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(message) => write!(f, "OTEL configuration error: {message}"),
            Self::Http(message) => write!(f, "OTEL HTTP error: {message}"),
            Self::Status { path, status } => {
                write!(f, "OTEL collector returned HTTP {status} for {path}")
            }
        }
    }
}

impl std::error::Error for OtelError {}

/// Summary of one export pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OtelExportReport {
    /// Whether the metrics payload was accepted.
    pub metrics_sent: bool,
    /// Number of spans exported to `/v1/traces`.
    pub traces_sent: usize,
}

/// W3C trace context for one server request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceContext {
    /// 16-byte trace id.
    pub trace_id: [u8; 16],
    /// 8-byte id for this server span.
    pub span_id: [u8; 8],
    /// Upstream parent span id parsed from a valid `traceparent`, if any.
    pub parent_span_id: Option<[u8; 8]>,
    /// W3C trace flags (bit 0 = sampled).
    pub flags: u8,
}

impl TraceContext {
    /// Creates a new root trace/span with sampled flag set.
    #[must_use]
    pub fn new_root() -> Self {
        let mut trace_id = random_bytes_16();
        while trace_id == [0_u8; 16] {
            trace_id = random_bytes_16();
        }
        let mut span_id = random_bytes_8();
        while span_id == [0_u8; 8] {
            span_id = random_bytes_8();
        }
        Self {
            trace_id,
            span_id,
            parent_span_id: None,
            flags: 1,
        }
    }

    /// Parses the incoming `traceparent` header (falling back to a new root
    /// trace when missing/invalid) and generates a fresh child span id.
    #[must_use]
    pub fn from_headers(headers: &HeaderMap) -> Self {
        let parsed = headers
            .get("traceparent")
            .and_then(|value| value.to_str().ok())
            .and_then(parse_traceparent);
        let Some((trace_id, parent_span_id, flags)) = parsed else {
            return Self::new_root();
        };
        let mut span_id = random_bytes_8();
        while span_id == [0_u8; 8] || span_id == parent_span_id {
            span_id = random_bytes_8();
        }
        Self {
            trace_id,
            span_id,
            parent_span_id: Some(parent_span_id),
            flags: flags & 1,
        }
    }

    /// Lowercase hex-encoded trace id (32 chars).
    #[must_use]
    pub fn trace_id_hex(&self) -> String {
        hex_encode(&self.trace_id)
    }

    /// Lowercase hex-encoded span id (16 chars).
    #[must_use]
    pub fn span_id_hex(&self) -> String {
        hex_encode(&self.span_id)
    }

    /// Formats the W3C `traceparent` value for this context.
    #[must_use]
    pub fn traceparent(&self) -> String {
        format!(
            "00-{}-{}-{:02x}",
            self.trace_id_hex(),
            self.span_id_hex(),
            self.flags
        )
    }

    /// Injects `traceparent` into outgoing request headers.
    pub fn inject_headers(&self, headers: &mut HeaderMap) {
        if let Ok(value) = HeaderValue::from_str(&self.traceparent()) {
            headers.insert("traceparent", value);
        }
    }
}

fn parse_traceparent(value: &str) -> Option<([u8; 16], [u8; 8], u8)> {
    let parts: Vec<&str> = value.trim().split('-').collect();
    if parts.len() != 4 || parts[0] != "00" {
        return None;
    }
    let trace_id = decode_hex_array::<16>(parts[1])?;
    let span_id = decode_hex_array::<8>(parts[2])?;
    if trace_id == [0_u8; 16] || span_id == [0_u8; 8] {
        return None;
    }
    if parts[3].len() != 2 {
        return None;
    }
    let flags = u8::from_str_radix(parts[3], 16).ok()?;
    Some((trace_id, span_id, flags))
}

fn decode_hex_array<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut output = [0_u8; N];
    for (index, byte) in output.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(output)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0_u8; N];
    if getrandom::fill(&mut bytes).is_err() {
        let nanos = now_unix_nanos();
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = (nanos.rotate_left(u32::try_from(index % 64).unwrap_or(0)) & 0xff) as u8;
        }
        bytes[0] ^= std::process::id() as u8;
    }
    bytes
}

fn random_bytes_16() -> [u8; 16] {
    random_bytes::<16>()
}

fn random_bytes_8() -> [u8; 8] {
    random_bytes::<8>()
}

#[derive(Debug, Clone)]
struct FinishedSpan {
    context: TraceContext,
    method: String,
    status: u16,
    start_nanos: u64,
    end_nanos: u64,
}

#[derive(Debug)]
struct BufferInner {
    spans: VecDeque<FinishedSpan>,
    max_spans: usize,
    dropped: u64,
}

/// Bounded in-memory buffer of completed request spans awaiting OTLP export.
#[derive(Debug, Clone)]
pub struct OtelTraceBuffer {
    inner: Arc<Mutex<BufferInner>>,
}

impl Default for OtelTraceBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl OtelTraceBuffer {
    /// Creates a buffer capped at 2,048 spans.
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_spans(DEFAULT_MAX_BUFFERED_SPANS)
    }

    /// Creates a buffer with an explicit span cap.
    #[must_use]
    pub fn with_max_spans(max_spans: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(BufferInner {
                spans: VecDeque::new(),
                max_spans,
                dropped: 0,
            })),
        }
    }

    /// Number of buffered spans.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().spans.len()
    }

    /// Returns `true` when no spans are buffered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Number of spans dropped because the buffer was full.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.lock().dropped
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BufferInner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn record(&self, span: FinishedSpan) {
        let mut inner = self.lock();
        if inner.spans.len() >= inner.max_spans {
            inner.dropped = inner.dropped.saturating_add(1);
            return;
        }
        inner.spans.push_back(span);
    }

    fn drain(&self) -> Vec<FinishedSpan> {
        self.lock().spans.drain(..).collect()
    }

    fn requeue_front(&self, spans: Vec<FinishedSpan>) {
        let mut inner = self.lock();
        for span in spans.into_iter().rev() {
            if inner.spans.len() >= inner.max_spans {
                inner.dropped = inner.dropped.saturating_add(1);
            } else {
                inner.spans.push_front(span);
            }
        }
    }

    fn otlp_json(&self, service_name: &str, spans: &[FinishedSpan]) -> Value {
        let spans: Vec<Value> = spans
            .iter()
            .map(|span| {
                let mut object = json!({
                    "traceId": span.context.trace_id_hex(),
                    "spanId": span.context.span_id_hex(),
                    "name": format!("{} request", span.method),
                    "kind": 2,
                    "startTimeUnixNano": span.start_nanos.to_string(),
                    "endTimeUnixNano": span.end_nanos.to_string(),
                    "attributes": [
                        { "key": "http.request.method", "value": { "stringValue": span.method } },
                        { "key": "http.response.status_code", "value": { "intValue": span.status.to_string() } }
                    ]
                });
                if let Some(parent) = span.context.parent_span_id {
                    object["parentSpanId"] = json!(hex_encode(&parent));
                }
                if span.status >= 500 {
                    object["status"] = json!({ "code": 2 });
                }
                object
            })
            .collect();
        json!({
            "resourceSpans": [{
                "resource": {
                    "attributes": [
                        { "key": "service.name", "value": { "stringValue": service_name } }
                    ]
                },
                "scopeSpans": [{
                    "scope": { "name": "sefir", "version": env!("CARGO_PKG_VERSION") },
                    "spans": spans
                }]
            }]
        })
    }
}

/// Axum middleware that extracts/generates W3C trace context, instruments a
/// `tracing` span, buffers a completed server span, and echoes `traceparent`
/// on the response.
pub async fn otel_trace_middleware(
    State(buffer): State<OtelTraceBuffer>,
    mut request: Request,
    next: Next,
) -> Response {
    let context = TraceContext::from_headers(request.headers());
    request.extensions_mut().insert(context);
    let method = request.method().as_str().to_owned();
    let start_nanos = now_unix_nanos();
    let parent = context
        .parent_span_id
        .map(|id| hex_encode(&id))
        .unwrap_or_else(|| "none".to_owned());
    let span = tracing::info_span!(
        "http_request",
        trace_id = %context.trace_id_hex(),
        span_id = %context.span_id_hex(),
        parent_span_id = %parent,
        method = %method
    );
    let started = std::time::Instant::now();
    let mut response = next.run(request).instrument(span).await;
    let elapsed_nanos = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    let status = response.status().as_u16();
    buffer.record(FinishedSpan {
        context,
        method,
        status,
        start_nanos,
        end_nanos: start_nanos.saturating_add(elapsed_nanos),
    });
    if let Ok(value) = HeaderValue::from_str(&context.traceparent()) {
        response.headers_mut().insert("traceparent", value);
    }
    response
}

/// Periodic OTLP/HTTP JSON exporter for [`Metrics`] and buffered request spans.
#[derive(Clone)]
pub struct OtelExporter {
    inner: Arc<OtelExporterInner>,
}

struct OtelExporterInner {
    config: OtelConfig,
    metrics: Metrics,
    buffer: OtelTraceBuffer,
    shutdown: watch::Sender<bool>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for OtelExporter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtelExporter")
            .field("endpoint", &self.inner.config.endpoint)
            .field("service_name", &self.inner.config.service_name)
            .field("export_interval", &self.inner.config.export_interval)
            .finish_non_exhaustive()
    }
}

impl Drop for OtelExporterInner {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        if let Ok(mut task) = self.task.lock()
            && let Some(handle) = task.take()
        {
            handle.abort();
        }
    }
}

impl OtelExporter {
    /// Starts the periodic exporter task.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when `config` is invalid.
    pub fn start(
        metrics: Metrics,
        buffer: OtelTraceBuffer,
        config: OtelConfig,
    ) -> Result<Self, ConfigError> {
        config.validate()?;
        let (shutdown, mut receiver) = watch::channel(false);
        let task_config = config.clone();
        let task_metrics = metrics.clone();
        let task_buffer = buffer.clone();
        let handle = tokio::spawn(async move {
            let client = match build_client(&task_config.timeout) {
                Ok(client) => client,
                Err(error) => {
                    tracing::error!(%error, "OTEL exporter could not build HTTP client");
                    return;
                }
            };
            let mut interval = tokio::time::interval(task_config.export_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;
            loop {
                tokio::select! {
                    changed = receiver.changed() => {
                        if changed.is_err() || *receiver.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        if let Err(error) = export_with_client(
                            &client,
                            &task_metrics,
                            &task_buffer,
                            &task_config,
                        ).await {
                            tracing::warn!(%error, "OTLP export failed");
                        }
                    }
                }
            }
        });
        Ok(Self {
            inner: Arc::new(OtelExporterInner {
                config,
                metrics,
                buffer,
                shutdown,
                task: Mutex::new(Some(handle)),
            }),
        })
    }

    /// Returns the trace buffer used by this exporter.
    #[must_use]
    pub fn trace_buffer(&self) -> OtelTraceBuffer {
        self.inner.buffer.clone()
    }

    /// Runs one export pass immediately (useful for shutdown hooks and tests).
    ///
    /// # Errors
    ///
    /// Returns [`OtelError`] for invalid config, transport failure, or
    /// non-success collector status.
    pub async fn export_now(&self) -> Result<OtelExportReport, OtelError> {
        export_once(&self.inner.metrics, &self.inner.buffer, &self.inner.config).await
    }

    /// Signals the background task to stop and waits for it to exit.
    pub async fn shutdown(&self) {
        let _ = self.inner.shutdown.send(true);
        let handle = self
            .inner
            .task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(handle) = handle {
            let _ = handle.await;
        }
    }
}

/// Runs one OTLP export pass with a one-off HTTP client.
///
/// # Errors
///
/// Returns [`OtelError`] for invalid config, transport failure, or
/// non-success collector status.
pub async fn export_once(
    metrics: &Metrics,
    buffer: &OtelTraceBuffer,
    config: &OtelConfig,
) -> Result<OtelExportReport, OtelError> {
    config
        .validate()
        .map_err(|error| OtelError::Config(error.to_string()))?;
    let client =
        build_client(&config.timeout).map_err(|error| OtelError::Http(error.to_string()))?;
    export_with_client(&client, metrics, buffer, config).await
}

fn build_client(timeout: &Duration) -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder().timeout(*timeout).build()
}

async fn export_with_client(
    client: &reqwest::Client,
    metrics: &Metrics,
    buffer: &OtelTraceBuffer,
    config: &OtelConfig,
) -> Result<OtelExportReport, OtelError> {
    let metrics_body = metrics.otlp_json(&config.service_name);
    post_json(
        client,
        &format!("{}/v1/metrics", config.base_endpoint()),
        &metrics_body,
    )
    .await?;

    let spans = buffer.drain();
    let traces_sent = spans.len();
    if !spans.is_empty() {
        let traces_body = buffer.otlp_json(&config.service_name, &spans);
        if let Err(error) = post_json(
            client,
            &format!("{}/v1/traces", config.base_endpoint()),
            &traces_body,
        )
        .await
        {
            buffer.requeue_front(spans);
            return Err(error);
        }
    }
    Ok(OtelExportReport {
        metrics_sent: true,
        traces_sent,
    })
}

async fn post_json(client: &reqwest::Client, url: &str, body: &Value) -> Result<(), OtelError> {
    const PATH_HINT: &str = "/v1/metrics";
    let encoded = serde_json::to_vec(body)
        .map_err(|error| OtelError::Config(format!("OTLP JSON encode failed: {error}")))?;
    let response = client
        .post(url)
        .header(header::CONTENT_TYPE, "application/json")
        .header(
            header::USER_AGENT,
            concat!("sefir-observe/", env!("CARGO_PKG_VERSION")),
        )
        .body(encoded)
        .send()
        .await
        .map_err(|error| OtelError::Http(error.to_string()))?;
    if !response.status().is_success() {
        let path = if url.ends_with("/v1/traces") {
            "/v1/traces"
        } else {
            PATH_HINT
        };
        return Err(OtelError::Status {
            path,
            status: response.status().as_u16(),
        });
    }
    Ok(())
}

fn now_unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(u128::from(u64::MAX)) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    use axum::Router;
    use axum::extract::State;
    use axum::routing::post;

    #[derive(Clone, Default)]
    struct Collector {
        received: Arc<Mutex<Vec<(String, Value)>>>,
    }

    async fn collect(State(collector): State<Collector>, request: Request) -> http::StatusCode {
        let path = request.uri().path().to_owned();
        let bytes = axum::body::to_bytes(request.into_body(), 2 * 1024 * 1024)
            .await
            .expect("body");
        let body: Value = serde_json::from_slice(&bytes).expect("json");
        collector.received.lock().expect("lock").push((path, body));
        http::StatusCode::OK
    }

    async fn spawn_collector() -> (String, Collector, JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let collector = Collector::default();
        let router = Router::new()
            .route("/v1/metrics", post(collect))
            .route("/v1/traces", post(collect))
            .with_state(collector.clone());
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        (format!("http://127.0.0.1:{port}"), collector, task)
    }

    #[test]
    fn trace_context_parses_injects_and_falls_back() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "traceparent",
            HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        );
        let context = TraceContext::from_headers(&headers);
        assert_eq!(context.trace_id_hex(), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_ne!(context.span_id_hex(), "00f067aa0ba902b7");
        assert_eq!(
            context.parent_span_id.map(|id| hex_encode(&id)),
            Some("00f067aa0ba902b7".to_owned())
        );
        assert_eq!(context.flags, 1);
        assert!(
            context
                .traceparent()
                .starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-")
        );
        let mut outgoing = HeaderMap::new();
        context.inject_headers(&mut outgoing);
        assert_eq!(
            outgoing.get("traceparent").and_then(|v| v.to_str().ok()),
            Some(context.traceparent().as_str())
        );

        for invalid in [
            "",
            "garbage",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-zz",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(
                "traceparent",
                HeaderValue::from_str(invalid).expect("header"),
            );
            let fallback = TraceContext::from_headers(&headers);
            assert!(fallback.parent_span_id.is_none(), "invalid: {invalid}");
            assert_ne!(fallback.trace_id_hex(), "4bf92f3577b34da6a3ce929d0e0e4736");
            assert!(fallback.traceparent().starts_with("00-"));
        }
    }

    #[test]
    fn trace_buffer_is_bounded_and_reports_drops() {
        let buffer = OtelTraceBuffer::with_max_spans(1);
        let context = TraceContext::new_root();
        let span = || FinishedSpan {
            context,
            method: "GET".to_owned(),
            status: 200,
            start_nanos: 1,
            end_nanos: 2,
        };
        buffer.record(span());
        buffer.record(span());
        assert_eq!(buffer.len(), 1);
        assert_eq!(buffer.dropped(), 1);
        let drained = buffer.drain();
        assert_eq!(drained.len(), 1);
        assert!(buffer.is_empty());
    }

    #[test]
    fn config_validation_rejects_bad_endpoints_and_durations() {
        assert!(OtelConfig::new("").validate().is_err());
        assert!(OtelConfig::new("not a url").validate().is_err());
        assert!(OtelConfig::new("ftp://collector").validate().is_err());
        assert!(
            OtelConfig::new("http://collector/path?x=1")
                .validate()
                .is_err()
        );
        assert!(OtelConfig::new("http://collector#frag").validate().is_err());
        assert!(
            OtelConfig::new("http://collector")
                .service_name("")
                .validate()
                .is_err()
        );
        assert!(
            OtelConfig::new("http://collector")
                .export_interval(Duration::ZERO)
                .validate()
                .is_err()
        );
        assert!(
            OtelConfig::new("http://collector")
                .timeout(Duration::ZERO)
                .validate()
                .is_err()
        );
        assert!(OtelConfig::new("http://127.0.0.1:4318").validate().is_ok());
        assert!(
            OtelConfig::new("https://collector.example")
                .validate()
                .is_ok()
        );
    }

    #[tokio::test]
    async fn middleware_propagates_traceparent_and_exporter_sends_otlp_json() {
        let (endpoint, collector, collector_task) = spawn_collector().await;
        let metrics = Metrics::new();
        metrics.record_request("GET", 200, Duration::from_millis(5));
        metrics.increment_counter("orders_created", &[("tenant", "demo")], 2);
        let buffer = OtelTraceBuffer::new();
        let app = Router::new()
            .route("/ping", axum::routing::get(|| async { "pong" }))
            .layer(axum::middleware::from_fn_with_state(
                buffer.clone(),
                otel_trace_middleware,
            ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = reqwest::Client::new();
        let response = client
            .get(format!("http://127.0.0.1:{port}/ping"))
            .header(
                "traceparent",
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            )
            .send()
            .await
            .expect("response");
        assert_eq!(response.status(), 200);
        let response_trace = response
            .headers()
            .get("traceparent")
            .and_then(|value| value.to_str().ok())
            .expect("response traceparent")
            .to_owned();
        assert!(response_trace.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"));
        assert_ne!(
            response_trace,
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        );
        task.abort();

        let config = OtelConfig::new(&endpoint)
            .service_name("checkout-api")
            .export_interval(Duration::from_secs(60));
        let exporter =
            OtelExporter::start(metrics.clone(), buffer.clone(), config.clone()).expect("start");
        let handle = exporter.clone();
        let export = tokio::spawn(async move { handle.export_now().await });
        let report = export.await.expect("join").expect("export");
        assert!(report.metrics_sent);
        assert_eq!(report.traces_sent, 1);
        exporter.shutdown().await;
        collector_task.abort();

        let received = collector.received.lock().expect("lock").clone();
        assert_eq!(received.len(), 2);
        let metrics_req = received
            .iter()
            .find(|(path, _)| path == "/v1/metrics")
            .expect("metrics");
        assert_eq!(
            metrics_req.1["resourceMetrics"][0]["resource"]["attributes"][0]["value"]["stringValue"],
            "checkout-api"
        );
        let traces_req = received
            .iter()
            .find(|(path, _)| path == "/v1/traces")
            .expect("traces");
        let span = &traces_req.1["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
        assert_eq!(span["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(span["parentSpanId"], "00f067aa0ba902b7");
        assert_eq!(span["attributes"][0]["value"]["stringValue"], "GET");
        assert_eq!(
            traces_req.1["resourceSpans"][0]["resource"]["attributes"][0]["value"]["stringValue"],
            "checkout-api"
        );

        // Collector failure surfaces an error and leaves queued spans buffered.
        let bad_config = OtelConfig::new("http://127.0.0.1:9").timeout(Duration::from_millis(100));
        buffer.record(FinishedSpan {
            context: TraceContext::new_root(),
            method: "POST".to_owned(),
            status: 500,
            start_nanos: 1,
            end_nanos: 2,
        });
        let result = export_once(&metrics, &buffer, &bad_config).await;
        assert!(matches!(
            result,
            Err(OtelError::Http(_)) | Err(OtelError::Status { .. })
        ));
        assert_eq!(buffer.len(), 1);
        assert!(OtelConfig::new("bad").validate().is_err());
    }
}
