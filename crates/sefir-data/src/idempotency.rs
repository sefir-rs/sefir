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
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Method, StatusCode};
use sefir_core::ApiError;
use sha2::{Digest, Sha256};

use crate::error::{DataError, DataResult};

const MAX_TRACKED_KEYS: usize = 100_000;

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
}

impl Default for IdempotencyConfig {
    fn default() -> Self {
        Self {
            header: "idempotency-key".to_owned(),
            ttl: Duration::from_secs(24 * 60 * 60),
            max_key_len: 255,
            max_body_bytes: 2 * 1024 * 1024,
            max_response_bytes: 4 * 1024 * 1024,
        }
    }
}

/// A response captured for idempotent replay.
#[derive(Debug, Clone)]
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

/// Process-local idempotency store with bounded size.
#[derive(Debug, Default)]
pub struct MemoryIdempotencyStore {
    entries: Mutex<HashMap<String, Entry>>,
}

impl MemoryIdempotencyStore {
    /// Creates an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn prune(entries: &mut HashMap<String, Entry>, now: SystemTime) {
        entries.retain(|_, entry| entry.expires_at > now);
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
        if entries.len() >= MAX_TRACKED_KEYS {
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
        if entries.len() >= MAX_TRACKED_KEYS {
            return Err(DataError::Config(
                "idempotency key table is full".to_owned(),
            ));
        }
        entries.insert(
            key.to_owned(),
            Entry {
                fingerprint: fingerprint.to_owned(),
                state: EntryState::InFlight,
                expires_at: now + ttl,
            },
        );
        Ok(IdempotencyBegin::New)
    }

    async fn complete(&self, key: &str, response: StoredResponse) -> DataResult<()> {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = entries.get_mut(key) {
            entry.state = EntryState::Completed(response);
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

    /// Creates idempotency middleware backed by [`MemoryIdempotencyStore`].
    #[must_use]
    pub fn in_memory(config: IdempotencyConfig) -> Self {
        Self::new(Arc::new(MemoryIdempotencyStore::new()), config)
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
}
