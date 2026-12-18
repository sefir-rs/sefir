//! In-memory test client for exercising an [`App`] without opening a socket.

use std::net::SocketAddr;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, header};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tower::ServiceExt;

use crate::app::App;

const TEST_BODY_LIMIT: usize = 16 * 1024 * 1024;

/// An in-memory client for an [`App`].
///
/// Each request is dispatched directly to the application's router, including
/// middleware, extractors, Problem Details fallbacks, and docs routes. No port
/// is bound and no network is used.
///
/// ```
/// # use sefir::prelude::*;
/// # use sefir::test::TestClient;
/// #[get("/ping")]
/// async fn ping() -> Json<&'static str> {
///     Json("pong")
/// }
///
/// # #[tokio::main]
/// # async fn main() {
/// let client = TestClient::new(App::new().routes(routes![ping]));
/// let response = client.get("/ping").send().await;
/// assert_eq!(response.status(), 200);
/// assert_eq!(response.json::<String>(), "pong");
/// # }
/// ```
pub struct TestClient {
    router: Router,
}

impl TestClient {
    /// Builds a client from a finalized application.
    #[must_use]
    pub fn new(app: App) -> Self {
        Self {
            router: app.into_router(),
        }
    }

    /// Builds a client from an already finalized router.
    #[must_use]
    pub fn from_router(router: Router) -> Self {
        Self { router }
    }

    /// Starts a request with an explicit HTTP method and URI.
    #[must_use]
    pub fn request(&self, method: Method, path: &str) -> TestRequest<'_> {
        TestRequest {
            client: self,
            method,
            path: path.to_owned(),
            headers: HeaderMap::new(),
            body: Vec::new(),
            peer_addr: None,
        }
    }

    /// Starts a `GET` request.
    #[must_use]
    pub fn get(&self, path: &str) -> TestRequest<'_> {
        self.request(Method::GET, path)
    }

    /// Starts a `POST` request.
    #[must_use]
    pub fn post(&self, path: &str) -> TestRequest<'_> {
        self.request(Method::POST, path)
    }

    /// Starts a `PUT` request.
    #[must_use]
    pub fn put(&self, path: &str) -> TestRequest<'_> {
        self.request(Method::PUT, path)
    }

    /// Starts a `PATCH` request.
    #[must_use]
    pub fn patch(&self, path: &str) -> TestRequest<'_> {
        self.request(Method::PATCH, path)
    }

    /// Starts a `DELETE` request.
    #[must_use]
    pub fn delete(&self, path: &str) -> TestRequest<'_> {
        self.request(Method::DELETE, path)
    }

    /// Starts an `OPTIONS` request, useful for CORS preflight tests.
    #[must_use]
    pub fn options(&self, path: &str) -> TestRequest<'_> {
        self.request(Method::OPTIONS, path)
    }
}

/// A request being assembled for the [`TestClient`].
pub struct TestRequest<'a> {
    client: &'a TestClient,
    method: Method,
    path: String,
    headers: HeaderMap,
    body: Vec<u8>,
    peer_addr: Option<SocketAddr>,
}

impl TestRequest<'_> {
    /// Adds or replaces a request header.
    ///
    /// # Panics
    ///
    /// Panics if the header name or value is not valid HTTP.
    #[must_use]
    pub fn header(mut self, name: &str, value: &str) -> Self {
        let name = HeaderName::from_bytes(name.as_bytes())
            .unwrap_or_else(|error| panic!("invalid test header name `{name}`: {error}"));
        let value = HeaderValue::from_str(value)
            .unwrap_or_else(|error| panic!("invalid test header value for `{name}`: {error}"));
        self.headers.insert(name, value);
        self
    }

    /// Serializes `value` as JSON and sets the JSON content type.
    ///
    /// # Panics
    ///
    /// Panics if `value` cannot be serialized, which indicates a broken
    /// `Serialize` implementation in a test payload.
    #[must_use]
    pub fn json<T: Serialize>(mut self, value: &T) -> Self {
        self.body = serde_json::to_vec(value)
            .unwrap_or_else(|error| panic!("failed to serialize JSON test body: {error}"));
        self.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        self
    }

    /// Sets a raw request body.
    #[must_use]
    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    /// Sets a raw `multipart/form-data` body with the given boundary.
    ///
    /// # Panics
    ///
    /// Panics if `boundary` is not a valid HTTP header value fragment.
    #[must_use]
    pub fn multipart(mut self, boundary: &str, body: impl Into<Vec<u8>>) -> Self {
        let header_value = format!("multipart/form-data; boundary={boundary}");
        self.body = body.into();
        self.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_str(&header_value)
                .unwrap_or_else(|error| panic!("invalid multipart boundary: {error}")),
        );
        self
    }

    /// Adds an `Authorization: Bearer <token>` header.
    ///
    /// # Panics
    ///
    /// Panics if the token is not a valid HTTP header value.
    #[must_use]
    pub fn bearer(self, token: &str) -> Self {
        self.header("authorization", &format!("Bearer {token}"))
    }

    /// Simulates the direct peer address of the client.
    ///
    /// The security middleware uses this for per-peer rate limiting. Without
    /// it, requests are treated as having no peer address and share one
    /// fallback bucket. Forwarded headers are never used to derive the peer.
    #[must_use]
    pub fn peer_addr(mut self, addr: SocketAddr) -> Self {
        self.peer_addr = Some(addr);
        self
    }

    /// Dispatches the request and returns the response.
    ///
    /// # Panics
    ///
    /// Panics only if the in-memory router's response body cannot be collected,
    /// which indicates a bug in a test or middleware.
    pub async fn send(self) -> TestResponse {
        let mut builder = Request::builder().method(self.method).uri(&self.path);
        if let Some(headers) = builder.headers_mut() {
            headers.extend(self.headers);
        }
        let mut request = builder.body(Body::from(self.body)).unwrap_or_else(|error| {
            panic!("failed to build test request for `{}`: {error}", self.path)
        });
        if let Some(peer_addr) = self.peer_addr {
            request.extensions_mut().insert(ConnectInfo(peer_addr));
        }
        let response = self
            .client
            .router
            .clone()
            .oneshot(request)
            .await
            .unwrap_or_else(|never| match never {});
        let status = response.status();
        let headers = response.headers().clone();
        let body = to_bytes(response.into_body(), TEST_BODY_LIMIT)
            .await
            .unwrap_or_else(|error| panic!("failed to collect test response body: {error}"))
            .to_vec();
        TestResponse {
            status,
            headers,
            body,
        }
    }
}

/// A response captured by the [`TestClient`].
pub struct TestResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl TestResponse {
    /// Returns the numeric status code.
    #[must_use]
    pub fn status(&self) -> u16 {
        self.status.as_u16()
    }

    /// Returns the status code.
    #[must_use]
    pub fn status_code(&self) -> StatusCode {
        self.status
    }

    /// Returns all response headers.
    #[must_use]
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Returns a header value as text, if present and valid UTF-8.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }

    /// Returns the raw response body.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.body
    }

    /// Returns the body decoded as UTF-8, replacing invalid sequences.
    #[must_use]
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// Deserializes the body as JSON.
    ///
    /// # Panics
    ///
    /// Panics if the body is not valid JSON for `T`; the panic includes the
    /// response body to make failing tests easier to diagnose.
    #[must_use]
    pub fn json<T: DeserializeOwned>(&self) -> T {
        serde_json::from_slice(&self.body).unwrap_or_else(|error| {
            panic!(
                "failed to deserialize test response as JSON: {error}; body: {}",
                self.text()
            )
        })
    }
}
