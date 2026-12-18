//! Idempotency-key replay protection for unsafe HTTP methods.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Method, StatusCode};
use sefir_core::ApiError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{DataError, DataResult};

const DEFAULT_MAX_ENTRIES: usize = 10_000;
const DEFAULT_MAX_STORED_BYTES: usize = 64 * 1024 * 1024;
const ENTRY_OVERHEAD_BYTES: usize = 64;

/// Configuration for idempotency middleware.
#[derive(Debug, Clone)]
pub struct IdempotencyConfig {
    /// Request header carrying the client idempotency key.
    pub header: String,
    /// How long completed responses are retained for replay.
    pub ttl: Duration,
    /// Maximum accepted idempotency key length.
    pub max_key_len: usize,
    /// Maximum request body size buffered to compute the fingerprint.
    pub max_body_bytes: usize,
    /// Maximum response body size stored for replay.
    pub max_response_bytes: usize,
    /// Maximum number of idempotency entries kept by the built-in memory
    /// store.
    pub max_entries: usize,
    /// Maximum total retained bytes (keys, fingerprints, headers, and
    /// responses) kept by the built-in memory store.
    pub max_stored_bytes: usize,
}

impl Default for IdempotencyConfig {
    fn default() -> Self {
        Self {
            header: "idempotency-key".to_owned(),
            ttl: Duration::from_secs(24 * 60 * 60),
            max_key_len: 255,
            max_body_bytes: 2 * 1024 * 1024,
            max_response_bytes: 4 * 1024 * 1024,
            max_entries: DEFAULT_MAX_ENTRIES,
            max_stored_bytes: DEFAULT_MAX_STORED_BYTES,
        }
    }
}

/// A response captured for idempotent replay.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response headers (hop-by-hop and content-length headers excluded).
    pub headers: Vec<(String, Vec<u8>)>,
    /// Response body bytes.
    pub body: Vec<u8>,
}

impl StoredResponse {
    /// Captures a response, failing when the body exceeds `max_body_bytes`.
    async fn capture(response: Response, max_body_bytes: usize) -> DataResult<Self> {
        let (parts, body) = response.into_parts();
        let bytes = to_bytes(body, max_body_bytes).await.map_err(|error| {
            DataError::Config(format!("response body could not be captured: {error}"))
        })?;
        let headers = parts
            .headers
            .iter()
            .filter(|(name, _)| {
                !matches!(
                    name.as_str(),
                    "connection"
                        | "keep-alive"
                        | "transfer-encoding"
                        | "content-length"
                        | "upgrade"
                        | "trailer"
                        | "date"
                )
            })
            .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
            .collect();
        Ok(Self {
            status: parts.status.as_u16(),
            headers,
            body: bytes.to_vec(),
        })
    }

    /// Reconstructs an HTTP response.
    #[must_use]
    pub fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut response = Response::new(Body::from(self.body));
        *response.status_mut() = status;
        for (name, value) in self.headers {
            if let (Ok(name), Ok(value)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_bytes(&value),
            ) {
                response.headers_mut().insert(name, value);
            }
        }
        response
    }
}

#[derive(Serialize, Deserialize)]
struct StoredResponseWire {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

/// Encodes a stored response compactly (base64 for header values and body).
pub(crate) fn encode_stored_response(response: &StoredResponse) -> DataResult<String> {
    let wire = StoredResponseWire {
        status: response.status,
        headers: response
            .headers
            .iter()
            .map(|(name, value)| (name.clone(), STANDARD.encode(value)))
            .collect(),
        body: STANDARD.encode(&response.body),
    };
    serde_json::to_string(&wire)
        .map_err(|error| DataError::Store(format!("idempotency response encode failed: {error}")))
}

/// Decodes a response produced by [`encode_stored_response`].
pub(crate) fn decode_stored_response(encoded: &str) -> DataResult<StoredResponse> {
    let wire: StoredResponseWire = serde_json::from_str(encoded).map_err(|error| {
        DataError::Store(format!("idempotency response decode failed: {error}"))
    })?;
    let mut headers = Vec::with_capacity(wire.headers.len());
    for (name, value) in wire.headers {
        let value = STANDARD.decode(value.as_bytes()).map_err(|error| {
            DataError::Store(format!("idempotency header decode failed: {error}"))
        })?;
        headers.push((name, value));
    }
    let body = STANDARD
        .decode(wire.body.as_bytes())
        .map_err(|error| DataError::Store(format!("idempotency body decode failed: {error}")))?;
    Ok(StoredResponse {
        status: wire.status,
        headers,
        body,
    })
}

/// Result of attempting to reserve an idempotency key.
#[derive(Debug, Clone)]
pub enum IdempotencyBegin {
    /// The key was unused (or expired); execute the handler and store the
    /// result with [`IdempotencyStore::complete`].
    New,
    /// The key already completed; replay this response.
    Replay(StoredResponse),
    /// The key is currently in flight or was used with a different request.
    Conflict,
}

/// Storage backend for idempotency keys.
///
/// Implement this trait to share replay state across instances (for example
/// with Redis or SQL). The built-in [`MemoryIdempotencyStore`] is
/// process-local.
#[async_trait]
pub trait IdempotencyStore: Send + Sync {
    /// Reserves `key` for `fingerprint` or returns an existing result.
    async fn begin(
        &self,
        key: &str,
        fingerprint: &str,
        ttl: Duration,
    ) -> DataResult<IdempotencyBegin>;
    /// Stores the completed response for `key`.
    async fn complete(&self, key: &str, response: StoredResponse) -> DataResult<()>;
    /// Releases an in-flight reservation so the request can be retried.
    async fn release(&self, key: &str) -> DataResult<()>;
}

#[derive(Debug)]
enum EntryState {
    InFlight,
    Completed(StoredResponse),
}

#[derive(Debug)]
struct Entry {
    fingerprint: String,
    state: EntryState,
    expires_at: SystemTime,
}

/// Process-local idempotency store with bounded entry count and byte budget.
#[derive(Debug)]
pub struct MemoryIdempotencyStore {
    entries: Mutex<HashMap<String, Entry>>,
    max_entries: usize,
    max_stored_bytes: usize,
}

impl Default for MemoryIdempotencyStore {
    fn default() -> Self {
        Self::with_limits(DEFAULT_MAX_ENTRIES, DEFAULT_MAX_STORED_BYTES)
    }
}

impl MemoryIdempotencyStore {
    /// Creates an empty store using the default entry and byte budgets.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty store with explicit entry and byte budgets.
    ///
    /// A zero limit rejects new reservations with a configuration error.
    #[must_use]
    pub fn with_limits(max_entries: usize, max_stored_bytes: usize) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            max_entries,
            max_stored_bytes,
        }
    }

    fn prune(entries: &mut HashMap<String, Entry>, now: SystemTime) {
        entries.retain(|_, entry| entry.expires_at > now);
    }

    fn entry_bytes(key: &str, entry: &Entry) -> usize {
        let state_bytes = match &entry.state {
            EntryState::InFlight => 0,
            EntryState::Completed(response) => {
                response.body.len()
                    + response
                        .headers
                        .iter()
                        .map(|(name, value)| name.len() + value.len())
                        .sum::<usize>()
            }
        };
        key.len()
            .saturating_add(entry.fingerprint.len())
            .saturating_add(state_bytes)
            .saturating_add(ENTRY_OVERHEAD_BYTES)
    }

    fn total_bytes(entries: &HashMap<String, Entry>) -> usize {
        entries.iter().fold(0usize, |total, (key, entry)| {
            total.saturating_add(Self::entry_bytes(key, entry))
        })
    }
}

#[async_trait]
impl IdempotencyStore for MemoryIdempotencyStore {
    async fn begin(
        &self,
        key: &str,
        fingerprint: &str,
        ttl: Duration,
    ) -> DataResult<IdempotencyBegin> {
        let now = SystemTime::now();
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if entries.len() >= self.max_entries {
            Self::prune(&mut entries, now);
        }
        if let Some(entry) = entries.get(key) {
            if entry.expires_at > now {
                if entry.fingerprint != fingerprint {
                    return Ok(IdempotencyBegin::Conflict);
                }
                return Ok(match &entry.state {
                    EntryState::InFlight => IdempotencyBegin::Conflict,
                    EntryState::Completed(response) => IdempotencyBegin::Replay(response.clone()),
                });
            }
            entries.remove(key);
        }
        if entries.len() >= self.max_entries {
            return Err(DataError::Config(
                "idempotency key table is full".to_owned(),
            ));
        }
        let reservation = Entry {
            fingerprint: fingerprint.to_owned(),
            state: EntryState::InFlight,
            expires_at: now + ttl,
        };
        let projected =
            Self::total_bytes(&entries).saturating_add(Self::entry_bytes(key, &reservation));
        if projected > self.max_stored_bytes {
            return Err(DataError::Config(
                "idempotency store byte budget is full".to_owned(),
            ));
        }
        entries.insert(key.to_owned(), reservation);
        Ok(IdempotencyBegin::New)
    }

    async fn complete(&self, key: &str, response: StoredResponse) -> DataResult<()> {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(entry) = entries.get_mut(key) else {
            return Ok(());
        };
        entry.state = EntryState::Completed(response);
        let total = Self::total_bytes(&entries);
        if total > self.max_stored_bytes {
            entries.remove(key);
            return Err(DataError::Config(
                "idempotency store byte budget is full".to_owned(),
            ));
        }
        Ok(())
    }

    async fn release(&self, key: &str) -> DataResult<()> {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        entries.remove(key);
        Ok(())
    }
}

/// Idempotency middleware state combining a store and configuration.
#[derive(Clone)]
pub struct Idempotency {
    store: Arc<dyn IdempotencyStore>,
    config: Arc<IdempotencyConfig>,
}

impl std::fmt::Debug for Idempotency {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Idempotency")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Idempotency {
    /// Creates idempotency middleware with a custom store.
    #[must_use]
    pub fn new(store: Arc<dyn IdempotencyStore>, config: IdempotencyConfig) -> Self {
        Self {
            store,
            config: Arc::new(config),
        }
    }

    /// Creates idempotency middleware backed by [`MemoryIdempotencyStore`]
    /// using the entry/byte budgets from `config`.
    #[must_use]
    pub fn in_memory(config: IdempotencyConfig) -> Self {
        let store =
            MemoryIdempotencyStore::with_limits(config.max_entries, config.max_stored_bytes);
        Self::new(Arc::new(store), config)
    }

    /// Returns the active configuration.
    #[must_use]
    pub fn config(&self) -> &IdempotencyConfig {
        &self.config
    }
}

/// Axum middleware that replays responses for repeated unsafe requests carrying
/// the configured idempotency header.
///
/// Apply with
/// `axum::middleware::from_fn_with_state(idempotency, sefir_data::idempotency_middleware)`,
/// or through the facade's `App::idempotency(...)` (feature `data`).
pub async fn idempotency_middleware(
    State(idempotency): State<Idempotency>,
    request: Request,
    next: Next,
) -> Response {
    if !matches!(
        *request.method(),
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        return next.run(request).await;
    }
    let config = &idempotency.config;
    let Some(raw_key) = request.headers().get(config.header.as_str()) else {
        return next.run(request).await;
    };
    let Ok(key) = raw_key.to_str() else {
        return invalid_key_response();
    };
    let key = key.to_owned();
    if key.is_empty()
        || key.len() > config.max_key_len
        || key
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return invalid_key_response();
    }

    let (parts, body) = request.into_parts();
    let bytes = match to_bytes(body, config.max_body_bytes).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "The request body is too large.",
            )
            .into_response();
        }
    };

    let scope = storage_key(&parts.method, &parts.uri, &parts.headers, &key);
    let fingerprint = request_fingerprint(&parts.method, &parts.uri, &parts.headers, &bytes);
    let begin = match idempotency
        .store
        .begin(&scope, &fingerprint, config.ttl)
        .await
    {
        Ok(begin) => begin,
        Err(error) => {
            return error.into_api_error().into_response();
        }
    };
    match begin {
        IdempotencyBegin::Replay(stored) => {
            let mut response = stored.into_response();
            response
                .headers_mut()
                .insert("x-idempotency-replayed", HeaderValue::from_static("true"));
            return response;
        }
        IdempotencyBegin::Conflict => {
            return ApiError::new(
                StatusCode::CONFLICT,
                "idempotency_conflict",
                "This Idempotency-Key was already used with a different request or is still in progress.",
            )
            .into_response();
        }
        IdempotencyBegin::New => {}
    }

    let request = Request::from_parts(parts, Body::from(bytes));
    let response = next.run(request).await;
    let status = response.status();
    if status.is_server_error() {
        if let Err(error) = idempotency.store.release(&scope).await {
            tracing::error!(%error, "failed to release idempotency key after server error");
        }
        return response;
    }
    let stored = match StoredResponse::capture(response, config.max_response_bytes).await {
        Ok(stored) => stored,
        Err(error) => {
            tracing::error!(%error, "response could not be stored for idempotency replay");
            if let Err(release_error) = idempotency.store.release(&scope).await {
                tracing::error!(%release_error, "failed to release idempotency key");
            }
            return ApiError::internal("The response could not be stored for idempotency.")
                .into_response();
        }
    };
    if let Err(error) = idempotency.store.complete(&scope, stored.clone()).await {
        tracing::error!(%error, "failed to store idempotent response");
        let _ = idempotency.store.release(&scope).await;
    }
    stored.into_response()
}

fn invalid_key_response() -> Response {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_idempotency_key",
        "The Idempotency-Key header is missing, malformed, or too long.",
    )
    .into_response()
}

fn storage_key(method: &Method, uri: &http::Uri, headers: &HeaderMap, key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(method.as_str().as_bytes());
    hasher.update(b"\n");
    hasher.update(
        uri.path_and_query()
            .map_or("", http::uri::PathAndQuery::as_str)
            .as_bytes(),
    );
    hasher.update(b"\n");
    hasher.update(key.as_bytes());
    hasher.update(b"\n");
    update_credentials(&mut hasher, headers);
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

fn request_fingerprint(
    method: &Method,
    uri: &http::Uri,
    headers: &HeaderMap,
    body: &[u8],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(method.as_str().as_bytes());
    hasher.update(b"\n");
    hasher.update(
        uri.path_and_query()
            .map_or("", http::uri::PathAndQuery::as_str)
            .as_bytes(),
    );
    hasher.update(b"\n");
    if let Some(content_type) = headers.get(header::CONTENT_TYPE) {
        hasher.update(content_type.as_bytes());
    }
    hasher.update(b"\n");
    update_credentials(&mut hasher, headers);
    hasher.update(b"\n");
    hasher.update(body);
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

fn update_credentials(hasher: &mut Sha256, headers: &HeaderMap) {
    if let Some(value) = headers.get(header::AUTHORIZATION) {
        hasher.update(value.as_bytes());
    }
    hasher.update(b"\n");
    if let Some(value) = headers.get(header::COOKIE) {
        hasher.update(value.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use axum::Json;
    use axum::Router;
    use axum::routing::post;

    use super::*;

    #[derive(Clone, Default)]
    struct Counter(Arc<AtomicU64>);

    async fn create(
        State(counter): State<Counter>,
        Json(body): Json<serde_json::Value>,
    ) -> Json<serde_json::Value> {
        let n = counter.0.fetch_add(1, Ordering::SeqCst) + 1;
        Json(serde_json::json!({ "call": n, "echo": body }))
    }

    fn app(idempotency: Idempotency) -> Router {
        Router::new()
            .route("/items", post(create))
            .with_state(Counter::default())
            .layer(axum::middleware::from_fn_with_state(
                idempotency,
                idempotency_middleware,
            ))
    }

    async fn send(
        app: &Router,
        key: Option<&str>,
        body: &serde_json::Value,
    ) -> (StatusCode, HeaderMap, serde_json::Value) {
        let mut builder = http::Request::builder()
            .method(Method::POST)
            .uri("/items")
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(key) = key {
            builder = builder.header("idempotency-key", key);
        }
        let request = builder
            .body(Body::from(serde_json::to_vec(body).expect("json")))
            .expect("request");
        let response = tower::ServiceExt::oneshot(app.clone(), request)
            .await
            .expect("response");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("body");
        let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, headers, json)
    }

    #[tokio::test]
    async fn replays_completed_response_and_rejects_fingerprint_mismatch() {
        let app = app(Idempotency::in_memory(IdempotencyConfig::default()));
        let body = serde_json::json!({ "name": "a" });

        let (status, _, first) = send(&app, Some("key-1"), &body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(first["call"], 1);

        let (status, headers, second) = send(&app, Some("key-1"), &body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(second["call"], 1, "handler must not run twice");
        assert_eq!(headers["x-idempotency-replayed"], "true");

        let (status, _, conflict) =
            send(&app, Some("key-1"), &serde_json::json!({ "name": "b" })).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(conflict["code"], "idempotency_conflict");

        let (status, _, no_key) = send(&app, None, &body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(no_key["call"], 2, "requests without a key execute normally");
    }

    #[tokio::test]
    async fn rejects_invalid_keys() {
        let app = app(Idempotency::in_memory(IdempotencyConfig::default()));
        let (status, _, body) = send(&app, Some("bad key"), &serde_json::json!({})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["code"], "invalid_idempotency_key");
    }

    #[tokio::test]
    async fn concurrent_in_flight_request_conflicts() {
        let store = Arc::new(MemoryIdempotencyStore::new());
        let begin = store
            .begin("k", "fp", Duration::from_secs(60))
            .await
            .expect("begin");
        assert!(matches!(begin, IdempotencyBegin::New));
        let conflict = store
            .begin("k", "fp", Duration::from_secs(60))
            .await
            .expect("second begin");
        assert!(matches!(conflict, IdempotencyBegin::Conflict));
        store.release("k").await.expect("release");
        let retry = store
            .begin("k", "fp", Duration::from_secs(60))
            .await
            .expect("retry begin");
        assert!(matches!(retry, IdempotencyBegin::New));
    }

    #[tokio::test]
    async fn memory_store_enforces_entry_and_byte_budgets() {
        let store = MemoryIdempotencyStore::with_limits(1, 512);
        assert!(matches!(
            store
                .begin("k1", "fp", Duration::from_secs(60))
                .await
                .expect("first"),
            IdempotencyBegin::New
        ));
        let oversized = StoredResponse {
            status: 200,
            headers: Vec::new(),
            body: vec![0; 1024],
        };
        assert!(
            store.complete("k1", oversized).await.is_err(),
            "response exceeding byte budget must fail"
        );
        assert!(matches!(
            store
                .begin("k2", "fp", Duration::from_secs(60))
                .await
                .expect("after budget eviction"),
            IdempotencyBegin::New
        ));
        assert!(
            store
                .begin("k3", "fp", Duration::from_secs(60))
                .await
                .is_err(),
            "entry budget must reject a second live key"
        );
    }
}
