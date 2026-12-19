//! Bounded batched forwarding for secret-free authentication audit events.
//!
//! [`BatchedAuditSink`] is a synchronous [`AuditSink`] that enqueues events on
//! a bounded Tokio channel without blocking request handlers. A
//! [`AuditBatchWorker`] sends batches to an async [`AuditBatchForwarder`] on a
//! flush interval or when `max_batch` fills. When the channel is full the sink
//! counts an overflow and, if configured with an [`AuditSink`] fallback (for
//! example a [`crate::FileAuditSink`]), passes the event there instead of
//! silently discarding it. The fallback itself protects durability.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use tokio::sync::mpsc;

use crate::audit::{AuditEvent, AuditSink};
use crate::crypto::random_token;
use crate::error::AuthError;

/// Batching configuration for [`BatchedAuditSink`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditBatchConfig {
    /// Maximum events sent in one [`AuditBatchForwarder::send`] call.
    pub max_batch: usize,
    /// Maximum queued events waiting for the worker.
    pub max_queue: usize,
    /// Maximum delay before a partial batch is flushed.
    pub flush_interval: Duration,
}

impl Default for AuditBatchConfig {
    fn default() -> Self {
        Self {
            max_batch: 64,
            max_queue: 4_096,
            flush_interval: Duration::from_secs(2),
        }
    }
}

impl AuditBatchConfig {
    /// Validates batch limits and interval.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] when a limit is zero or interval is zero.
    pub fn validate(&self) -> Result<(), AuthError> {
        if self.max_batch == 0 {
            return Err(AuthError::Config(
                "audit batch max_batch must be positive".to_owned(),
            ));
        }
        if self.max_queue == 0 {
            return Err(AuthError::Config(
                "audit batch max_queue must be positive".to_owned(),
            ));
        }
        if self.flush_interval.is_zero() {
            return Err(AuthError::Config(
                "audit batch flush_interval must be positive".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Async destination receiving non-empty audit event batches.
#[async_trait]
pub trait AuditBatchForwarder: Send + Sync {
    /// Delivers one ordered batch. Returning an error leaves the batch queued
    /// in the worker for retry on the next flush interval.
    ///
    /// # Errors
    ///
    /// Returns a short non-secret error string for transport or collector
    /// failures.
    async fn send(&self, events: &[AuditEvent]) -> Result<(), String>;
}

/// Statistics returned when an [`AuditBatchWorker`] drains or exits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AuditBatchReport {
    /// Events received by the worker from the channel.
    pub received: u64,
    /// Batches successfully delivered.
    pub delivered_batches: u64,
    /// Events successfully delivered.
    pub delivered_events: u64,
    /// Failed delivery attempts.
    pub failed_batches: u64,
    /// Events in failed batches (retried next flush).
    pub failed_events: u64,
    /// Events still queued when the worker stopped because delivery kept
    /// failing after channel close.
    pub undelivered_events: u64,
}

/// Non-blocking synchronous [`AuditSink`] feeding a bounded batch worker.
#[derive(Clone)]
pub struct BatchedAuditSink {
    sender: mpsc::Sender<AuditEvent>,
    overflowed: Arc<AtomicU64>,
    fallback: Option<Arc<dyn AuditSink>>,
}

impl std::fmt::Debug for BatchedAuditSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BatchedAuditSink")
            .field("overflowed", &self.overflowed.load(Ordering::Relaxed))
            .field("has_fallback", &self.fallback.is_some())
            .finish_non_exhaustive()
    }
}

impl BatchedAuditSink {
    /// Creates a bounded sink and its worker. Spawn [`AuditBatchWorker::run`]
    /// on the Tokio runtime and keep the sink in the application audit hook.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] when `config` is invalid.
    pub fn channel(
        forwarder: Arc<dyn AuditBatchForwarder>,
        config: AuditBatchConfig,
    ) -> Result<(Self, AuditBatchWorker), AuthError> {
        config.validate()?;
        let (sender, receiver) = mpsc::channel(config.max_queue);
        let sink = Self {
            sender,
            overflowed: Arc::new(AtomicU64::new(0)),
            fallback: None,
        };
        let worker = AuditBatchWorker {
            receiver,
            forwarder,
            config,
            buffer: std::collections::VecDeque::new(),
        };
        Ok((sink, worker))
    }

    /// Installs a synchronous fallback sink used when the channel is full or
    /// closed, preventing silent event loss.
    #[must_use]
    pub fn with_fallback(mut self, fallback: Arc<dyn AuditSink>) -> Self {
        self.fallback = Some(fallback);
        self
    }

    /// Number of events that hit a full/closed queue.
    #[must_use]
    pub fn overflowed(&self) -> u64 {
        self.overflowed.load(Ordering::Relaxed)
    }
}

impl AuditSink for BatchedAuditSink {
    fn record(&self, event: AuditEvent) {
        match self.sender.try_send(event) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(event)) => {
                self.overflowed.fetch_add(1, Ordering::Relaxed);
                if let Some(fallback) = &self.fallback {
                    fallback.record(event);
                } else {
                    tracing::error!("batched audit queue is full; event dropped");
                }
            }
            Err(mpsc::error::TrySendError::Closed(event)) => {
                self.overflowed.fetch_add(1, Ordering::Relaxed);
                if let Some(fallback) = &self.fallback {
                    fallback.record(event);
                } else {
                    tracing::error!("batched audit worker is closed; event dropped");
                }
            }
        }
    }
}

/// Async worker draining [`BatchedAuditSink`] batches.
pub struct AuditBatchWorker {
    receiver: mpsc::Receiver<AuditEvent>,
    forwarder: Arc<dyn AuditBatchForwarder>,
    config: AuditBatchConfig,
    buffer: std::collections::VecDeque<AuditEvent>,
}

impl std::fmt::Debug for AuditBatchWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditBatchWorker")
            .field("buffered", &self.buffer.len())
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl AuditBatchWorker {
    /// Runs until every `BatchedAuditSink` sender is dropped, flushing partial
    /// batches on `flush_interval`. Failed batches stay at the front for retry;
    /// on shutdown one final failed attempt is reported in the result.
    pub async fn run(mut self) -> AuditBatchReport {
        let mut report = AuditBatchReport::default();
        let interval = self.config.flush_interval;
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
        loop {
            tokio::select! {
                maybe = self.receiver.recv() => {
                    match maybe {
                        Some(event) => {
                            report.received = report.received.saturating_add(1);
                            self.buffer.push_back(event);
                            while self.buffer.len() >= self.config.max_batch {
                                self.flush_one(&mut report, true).await;
                            }
                        }
                        None => {
                            while !self.buffer.is_empty() {
                                if !self.flush_one(&mut report, false).await {
                                    report.undelivered_events = self.buffer.len() as u64;
                                    break;
                                }
                            }
                            return report;
                        }
                    }
                }
                _ = ticker.tick() => {
                    while self.buffer.len() >= self.config.max_batch {
                        self.flush_one(&mut report, true).await;
                    }
                    if !self.buffer.is_empty() {
                        self.flush_one(&mut report, true).await;
                    }
                }
            }
        }
    }

    async fn flush_one(&mut self, report: &mut AuditBatchReport, retry: bool) -> bool {
        let count = self.buffer.len().min(self.config.max_batch);
        if count == 0 {
            return true;
        }
        let batch: Vec<AuditEvent> = self.buffer.drain(..count).collect();
        match self.forwarder.send(&batch).await {
            Ok(()) => {
                report.delivered_batches = report.delivered_batches.saturating_add(1);
                report.delivered_events = report
                    .delivered_events
                    .saturating_add(u64::try_from(batch.len()).unwrap_or(u64::MAX));
                true
            }
            Err(error) => {
                report.failed_batches = report.failed_batches.saturating_add(1);
                report.failed_events = report
                    .failed_events
                    .saturating_add(u64::try_from(batch.len()).unwrap_or(u64::MAX));
                tracing::warn!(%error, events = batch.len(), "audit batch forwarding failed");
                if retry {
                    for event in batch.into_iter().rev() {
                        self.buffer.push_front(event);
                    }
                }
                false
            }
        }
    }
}

/// Durable local spool wrapping another [`AuditBatchForwarder`].
///
/// Events are forwarded directly while the spool is empty. If the collector
/// fails, the batch is written as a `0600` JSON file (create-new + fsync) in
/// `directory` and `send` returns `Ok(())` because delivery is now durable.
/// Later calls flush spool files oldest-first before sending new events, so
/// ordering is preserved. When the spool already contains files and the
/// collector still fails, new batches are appended to the spool while capacity
/// allows; if the spool is full or unreadable, `send` returns `Err` so the
/// [`AuditBatchWorker`] keeps the batch in memory and retries later.
#[derive(Clone)]
pub struct SpoolingAuditForwarder {
    directory: PathBuf,
    inner: Arc<dyn AuditBatchForwarder>,
    max_spooled_batches: usize,
}

impl std::fmt::Debug for SpoolingAuditForwarder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpoolingAuditForwarder")
            .field("directory", &self.directory)
            .field("max_spooled_batches", &self.max_spooled_batches)
            .finish_non_exhaustive()
    }
}

impl SpoolingAuditForwarder {
    /// Creates a spool over `directory` wrapping `inner`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for an empty directory or zero capacity,
    /// or [`AuthError::Store`] if the directory cannot be created.
    pub fn new(
        directory: impl Into<PathBuf>,
        inner: Arc<dyn AuditBatchForwarder>,
        max_spooled_batches: usize,
    ) -> Result<Self, AuthError> {
        let directory = directory.into();
        if directory.as_os_str().is_empty() {
            return Err(AuthError::Config(
                "audit spool directory must not be empty".to_owned(),
            ));
        }
        if max_spooled_batches == 0 {
            return Err(AuthError::Config(
                "audit spool capacity must be positive".to_owned(),
            ));
        }
        std::fs::create_dir_all(&directory).map_err(|error| {
            AuthError::Store(format!("could not create audit spool directory: {error}"))
        })?;
        Ok(Self {
            directory,
            inner,
            max_spooled_batches,
        })
    }

    /// Returns the spool directory.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Returns the number of spooled batch files.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] when the directory cannot be read.
    pub fn spooled_batches(&self) -> Result<usize, AuthError> {
        Ok(self.spool_files()?.len())
    }

    fn spool_files(&self) -> Result<Vec<PathBuf>, AuthError> {
        let entries = std::fs::read_dir(&self.directory).map_err(|error| {
            AuthError::Store(format!("could not read audit spool directory: {error}"))
        })?;
        let mut files: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
            .collect();
        files.sort();
        Ok(files)
    }

    fn write_spool_file(&self, events: &[AuditEvent]) -> Result<PathBuf, AuthError> {
        let existing = self.spool_files()?;
        if existing.len() >= self.max_spooled_batches {
            return Err(AuthError::Store(
                "audit spool is full; collector unavailable".to_owned(),
            ));
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let name = format!("{:020}-{}.json", nanos, random_token(8)?);
        let path = self.directory.join(name);
        let encoded = serde_json::to_vec(events)
            .map_err(|error| AuthError::Store(format!("audit spool encode failed: {error}")))?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&path)
            .map_err(|error| AuthError::Store(format!("audit spool create failed: {error}")))?;
        file.write_all(&encoded)
            .and_then(|()| file.sync_data())
            .map_err(|error| {
                let _ = std::fs::remove_file(&path);
                AuthError::Store(format!("audit spool write failed: {error}"))
            })?;
        Ok(path)
    }

    /// Flushes spooled batches oldest-first, returning how many were delivered.
    ///
    /// # Errors
    ///
    /// Returns an error when a spool file cannot be read/decoded or the
    /// collector rejects the batch; undelivered files remain on disk.
    pub async fn flush_spool(&self) -> Result<usize, String> {
        let files = self.spool_files().map_err(|error| error.to_string())?;
        let mut delivered = 0;
        for path in files {
            let bytes = std::fs::read(&path)
                .map_err(|error| format!("audit spool read failed: {error}"))?;
            let events: Vec<AuditEvent> = serde_json::from_slice(&bytes)
                .map_err(|error| format!("audit spool decode failed: {error}"))?;
            self.inner.send(&events).await?;
            std::fs::remove_file(&path)
                .map_err(|error| format!("audit spool remove failed: {error}"))?;
            delivered += 1;
        }
        Ok(delivered)
    }
}

#[async_trait]
impl AuditBatchForwarder for SpoolingAuditForwarder {
    async fn send(&self, events: &[AuditEvent]) -> Result<(), String> {
        if events.is_empty() {
            return Ok(());
        }
        let spooled = self.spool_files().map_err(|error| error.to_string())?.len();
        if spooled > 0 && self.flush_spool().await.is_err() {
            self.write_spool_file(events)
                .map_err(|error| error.to_string())?;
            return Ok(());
        }
        match self.inner.send(events).await {
            Ok(()) => Ok(()),
            Err(collector_error) => {
                self.write_spool_file(events)
                    .map_err(|spool_error| format!("{collector_error}; {spool_error}"))?;
                Ok(())
            }
        }
    }
}

/// HTTP audit forwarder using [`sefir_security::SafeHttpClient`].
///
/// POSTs `{"events": [...]}` as JSON to `endpoint` and accepts any 2xx status.
/// Configure `SafeHttpClient` with HTTPS/host allowlists and limits; events are
/// secret-free by construction, but the collector endpoint and transport are
/// still application/operator responsibilities.
#[cfg(feature = "audit-forward")]
#[derive(Clone)]
pub struct HttpAuditForwarder {
    client: sefir_security::SafeHttpClient,
    endpoint: String,
}

#[cfg(feature = "audit-forward")]
impl std::fmt::Debug for HttpAuditForwarder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpAuditForwarder")
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "audit-forward")]
impl HttpAuditForwarder {
    /// Creates a forwarder posting batches to `endpoint`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] when `endpoint` is empty or does not start
    /// with `http://` or `https://`.
    pub fn new(
        endpoint: impl Into<String>,
        client: sefir_security::SafeHttpClient,
    ) -> Result<Self, AuthError> {
        let endpoint = endpoint.into();
        let trimmed = endpoint.trim();
        if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
            return Err(AuthError::Config(
                "audit forwarder endpoint must be an absolute http(s) URL".to_owned(),
            ));
        }
        Ok(Self {
            client,
            endpoint: trimmed.to_owned(),
        })
    }
}

#[cfg(feature = "audit-forward")]
#[async_trait]
impl AuditBatchForwarder for HttpAuditForwarder {
    async fn send(&self, events: &[AuditEvent]) -> Result<(), String> {
        if events.is_empty() {
            return Ok(());
        }
        let response = self
            .client
            .post_json(&self.endpoint, &serde_json::json!({ "events": events }))
            .await
            .map_err(|error| error.to_string())?;
        if response.status.is_success() {
            Ok(())
        } else {
            Err(format!(
                "audit collector returned HTTP {}",
                response.status.as_u16()
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use crate::audit::{AuditAction, AuditOutcome, MemoryAuditSink};

    fn event(index: u64) -> AuditEvent {
        AuditEvent::new(AuditAction::LoginFailed, AuditOutcome::Failure)
            .with_subject(format!("user-{index}"))
            .with_timestamp(1_700_000_000 + index)
    }

    struct RecordingForwarder {
        batches: Mutex<Vec<Vec<AuditEvent>>>,
        fail_first: AtomicU64,
    }

    #[async_trait]
    impl AuditBatchForwarder for RecordingForwarder {
        async fn send(&self, events: &[AuditEvent]) -> Result<(), String> {
            let mut remaining = self.fail_first.load(Ordering::SeqCst);
            let mut should_fail = false;
            while remaining > 0 {
                match self.fail_first.compare_exchange_weak(
                    remaining,
                    remaining - 1,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                ) {
                    Ok(_) => {
                        should_fail = true;
                        break;
                    }
                    Err(actual) => remaining = actual,
                }
            }
            if should_fail {
                return Err("transient collector outage".to_owned());
            }
            self.batches.lock().expect("lock").push(events.to_vec());
            Ok(())
        }
    }

    #[tokio::test]
    async fn batches_flush_on_limits_interval_shutdown_and_retry() {
        let config = AuditBatchConfig {
            max_batch: 2,
            max_queue: 8,
            flush_interval: Duration::from_millis(20),
        };
        let forwarder = Arc::new(RecordingForwarder {
            batches: Mutex::new(Vec::new()),
            fail_first: AtomicU64::new(1),
        });
        let (sink, worker) =
            BatchedAuditSink::channel(forwarder.clone(), config.clone()).expect("channel");
        let task = tokio::spawn(worker.run());
        let sink_clone = sink.clone();
        for index in 0..5 {
            sink_clone.record(event(index));
        }
        // One event remains buffered and is flushed by the interval.
        sink_clone.record(event(5));
        drop(sink);
        drop(sink_clone);
        let report = task.await.expect("worker");
        assert_eq!(report.received, 6);
        assert_eq!(report.failed_batches, 1);
        assert_eq!(report.delivered_events, 6);
        assert_eq!(report.undelivered_events, 0);
        let batches = forwarder.batches.lock().expect("lock").clone();
        let total: usize = batches.iter().map(Vec::len).sum();
        assert_eq!(total, 6);
        assert!(
            batches
                .iter()
                .all(|batch| !batch.is_empty() && batch.len() <= 2)
        );
        assert_eq!(batches[0][0].subject.as_deref(), Some("user-0"));
        let last = batches.last().expect("last");
        assert_eq!(last[0].subject.as_deref(), Some("user-4"));
        assert_eq!(last[1].subject.as_deref(), Some("user-5"));
    }

    #[tokio::test]
    async fn full_queue_uses_fallback_and_counts_overflow() {
        let forwarder = Arc::new(RecordingForwarder {
            batches: Mutex::new(Vec::new()),
            fail_first: AtomicU64::new(0),
        });
        let config = AuditBatchConfig {
            max_batch: 4,
            max_queue: 1,
            flush_interval: Duration::from_secs(60),
        };
        let fallback = Arc::new(MemoryAuditSink::new());
        let (sink, worker) = BatchedAuditSink::channel(forwarder, config).expect("channel");
        let sink = sink.with_fallback(fallback.clone());
        // No worker running yet: first enqueues, second hits the full queue.
        sink.record(event(1));
        sink.record(event(2));
        assert_eq!(sink.overflowed(), 1);
        assert_eq!(fallback.len(), 1);
        assert_eq!(fallback.events()[0].subject.as_deref(), Some("user-2"));
        let task = tokio::spawn(worker.run());
        drop(sink);
        let report = task.await.expect("worker");
        assert_eq!(report.delivered_events, 1);
    }

    #[test]
    fn batch_config_validation_rejects_zero_values() {
        assert!(AuditBatchConfig::default().validate().is_ok());
        let config = AuditBatchConfig {
            max_batch: 0,
            ..AuditBatchConfig::default()
        };
        assert!(matches!(config.validate(), Err(AuthError::Config(_))));
        let config = AuditBatchConfig {
            max_queue: 0,
            ..AuditBatchConfig::default()
        };
        assert!(config.validate().is_err());
        let config = AuditBatchConfig {
            flush_interval: Duration::ZERO,
            ..AuditBatchConfig::default()
        };
        assert!(config.validate().is_err());
    }

    #[cfg(feature = "audit-forward")]
    #[tokio::test]
    async fn http_forwarder_posts_batches_to_collector() {
        use axum::Json;
        use axum::Router;
        use axum::routing::post;
        use serde_json::Value;

        #[derive(Clone, Default)]
        struct Collector(Arc<Mutex<Vec<Value>>>);

        async fn collect(
            axum::extract::State(collector): axum::extract::State<Collector>,
            Json(body): Json<Value>,
        ) -> http::StatusCode {
            collector.0.lock().expect("lock").push(body);
            http::StatusCode::NO_CONTENT
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let collector = Collector::default();
        let router = Router::new()
            .route("/audit", post(collect))
            .with_state(collector.clone());
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        let client = sefir_security::SafeHttpClient::new()
            .allow_http(true)
            .allow_private_networks(true)
            .allow_port(port)
            .allowed_hosts(["127.0.0.1"])
            .timeout(Duration::from_secs(5));
        let forwarder = HttpAuditForwarder::new(format!("http://127.0.0.1:{port}/audit"), client)
            .expect("forwarder");
        forwarder
            .send(&[event(1), event(2)])
            .await
            .expect("deliver batch");
        server.abort();
        let received = collector.0.lock().expect("lock").clone();
        assert_eq!(received.len(), 1);
        assert_eq!(received[0]["events"].as_array().expect("events").len(), 2);
        assert_eq!(received[0]["events"][0]["subject"], "user-1");
        assert!(
            HttpAuditForwarder::new("relative/path", sefir_security::SafeHttpClient::new())
                .is_err()
        );
    }

    #[tokio::test]
    async fn spooling_forwarder_persists_outages_and_replays_in_order() {
        struct SwitchForwarder {
            failing: AtomicU64,
            batches: Mutex<Vec<Vec<AuditEvent>>>,
        }
        #[async_trait]
        impl AuditBatchForwarder for SwitchForwarder {
            async fn send(&self, events: &[AuditEvent]) -> Result<(), String> {
                if self.failing.load(Ordering::SeqCst) == 1 {
                    return Err("collector down".to_owned());
                }
                self.batches.lock().expect("lock").push(events.to_vec());
                Ok(())
            }
        }
        let directory = std::env::temp_dir().join(format!(
            "sefir-audit-spool-{}-{}",
            std::process::id(),
            crate::crypto::random_hex(4).expect("name")
        ));
        let inner = Arc::new(SwitchForwarder {
            failing: AtomicU64::new(1),
            batches: Mutex::new(Vec::new()),
        });
        let spool = SpoolingAuditForwarder::new(&directory, inner.clone(), 2).expect("spool");
        spool
            .send(&[event(1), event(2)])
            .await
            .expect("persisted while collector down");
        assert_eq!(spool.spooled_batches().expect("count"), 1);
        spool
            .send(&[event(3)])
            .await
            .expect("second batch persisted");
        assert_eq!(spool.spooled_batches().expect("count"), 2);
        // Full spool fails closed while collector remains down.
        let error = spool.send(&[event(4)]).await.expect_err("spool full");
        assert!(error.contains("spool is full"));
        assert_eq!(spool.spooled_batches().expect("count"), 2);

        inner.failing.store(0, Ordering::SeqCst);
        spool
            .send(&[event(5)])
            .await
            .expect("flush spool and direct send");
        assert_eq!(spool.spooled_batches().expect("count"), 0);
        let batches = inner.batches.lock().expect("lock").clone();
        let flattened: Vec<u64> = batches
            .iter()
            .flat_map(|batch| batch.iter().map(|ev| ev.at - 1_700_000_000))
            .collect();
        assert_eq!(flattened, vec![1, 2, 3, 5]);
        assert!(spool.flush_spool().await.expect("empty flush") == 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            inner.failing.store(1, Ordering::SeqCst);
            spool.send(&[event(6)]).await.expect("spool again");
            let file = std::fs::read_dir(&directory)
                .expect("dir")
                .next()
                .expect("entry")
                .expect("file")
                .path();
            let mode = std::fs::metadata(&file).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = std::fs::remove_dir_all(&directory);
        assert!(
            SpoolingAuditForwarder::new(
                "",
                Arc::new(RecordingForwarder {
                    batches: Mutex::new(Vec::new()),
                    fail_first: AtomicU64::new(0),
                }),
                1
            )
            .is_err()
        );
        assert!(
            SpoolingAuditForwarder::new(
                &directory,
                Arc::new(RecordingForwarder {
                    batches: Mutex::new(Vec::new()),
                    fail_first: AtomicU64::new(0),
                }),
                0
            )
            .is_err()
        );
    }
}
