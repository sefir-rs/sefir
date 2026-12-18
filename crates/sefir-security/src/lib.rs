//! Baseline HTTP security middleware for Sefir.
//!
//! [`Security`] is a cloneable configuration value. Apply it with the facade's
//! `App::security(...)`; the middleware then:
//!
//! 1. rejects oversized request URIs and headers,
//! 2. enforces an optional host allowlist,
//! 3. applies an optional in-memory per-peer rate limit,
//! 4. bounds concurrent in-flight requests with an optional semaphore,
//! 5. applies a request timeout (30 seconds by default), and
//! 6. adds security headers to every response, including errors.
//!
//! Every rejection is an RFC 9457 Problem Details response with a stable code.
//! Rate limiting uses the direct peer address from `ConnectInfo<SocketAddr>`;
//! forwarded headers are deliberately ignored until trusted-proxy support is
//! configured, so a client cannot bypass limits by changing a header.

#![doc(html_root_url = "https://docs.rs/sefir-security/0.1.0")]

#[cfg(feature = "client")]
pub mod client;
mod cors;
mod forwarded;
mod headers;
mod rate_limit;
#[cfg(feature = "redis")]
mod redis_limit;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use ipnet::IpNet;
use sefir_core::{ApiError, ConfigError};
use tokio::sync::Semaphore;

#[cfg(feature = "client")]
pub use client::{SafeHttpClient, SafeHttpError, SafeResponse, is_public_ip};
pub use cors::Cors;
pub use forwarded::ClientIp;
pub use headers::{HeaderPolicy, Hsts};
pub use rate_limit::{RateLimit, RateLimitDecision, RateLimitError, RateLimiter};
#[cfg(feature = "redis")]
pub use redis_limit::RedisRateLimit;

const DEFAULT_MAX_URI_BYTES: usize = 8 * 1024;
const DEFAULT_MAX_HEADER_COUNT: usize = 100;
const DEFAULT_MAX_HEADER_VALUE_BYTES: usize = 8 * 1024;
const DEFAULT_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// HTTP security policy applied to a Sefir application.
///
/// The defaults are deliberately conservative for API responses:
///
/// | Control | Default |
/// |---|---|
/// | Security headers | [`HeaderPolicy::default`] (CSP `frame-ancestors 'none'`, nosniff, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, restrictive `Permissions-Policy`, COOP/CORP `same-origin`) |
/// | Host allowlist | empty (any host) — configure in production |
/// | Trusted proxies | none — all forwarded headers are ignored |
/// | CORS | disabled (deny by default; enable with [`Security::cors`]) |
/// | Max request URI | 8 KiB |
/// | Max header count / value size | 100 headers / 8 KiB per value |
/// | Max body | 2 MiB (enforced by Axum's body-limit layer, which the facade applies) |
/// | Request timeout | 30 seconds |
/// | Max concurrency | unlimited |
/// | Rate limit | disabled |
/// | HSTS | disabled |
///
/// `allowed_hosts` being empty is a development-friendly default, not a
/// production recommendation. The production profile planned after v0.2 will
/// refuse to start without an explicit host list.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
/// use sefir_security::{HeaderPolicy, Hsts, RateLimit, Security};
///
/// let mut headers = HeaderPolicy::default();
/// headers.content_security_policy =
///     Some("default-src 'none'; frame-ancestors 'none'".to_owned());
/// headers.hsts = Some(
///     Hsts::new(Duration::from_secs(31_536_000)).include_subdomains(true),
/// );
///
/// let security = Security::new()
///     .headers(headers)
///     .allowed_hosts(["api.example.com"])
///     .max_body_bytes(256 * 1024)
///     .max_concurrency(1_024)
///     .rate_limit(RateLimit::new(600, Duration::from_secs(60)))
///     .request_timeout(Duration::from_secs(15))
///     .assume_https(true);
///
/// assert_eq!(security.max_body_bytes_limit(), 256 * 1024);
/// ```
#[derive(Debug, Clone)]
pub struct Security {
    headers: HeaderPolicy,
    cors: Option<Cors>,
    allowed_hosts: Vec<String>,
    trusted_proxies: Vec<IpNet>,
    max_uri_bytes: usize,
    max_header_count: usize,
    max_header_value_bytes: usize,
    max_body_bytes: usize,
    request_timeout: Option<Duration>,
    concurrency: Option<Arc<Semaphore>>,
    rate_limit: Option<Arc<dyn RateLimiter>>,
    assume_https: bool,
}

impl Default for Security {
    fn default() -> Self {
        Self {
            headers: HeaderPolicy::default(),
            cors: None,
            allowed_hosts: Vec::new(),
            trusted_proxies: Vec::new(),
            max_uri_bytes: DEFAULT_MAX_URI_BYTES,
            max_header_count: DEFAULT_MAX_HEADER_COUNT,
            max_header_value_bytes: DEFAULT_MAX_HEADER_VALUE_BYTES,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            request_timeout: Some(DEFAULT_REQUEST_TIMEOUT),
            concurrency: None,
            rate_limit: None,
            assume_https: false,
        }
    }
}

impl Security {
    /// Creates a policy with the secure defaults described on [`Security`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the response header policy.
    #[must_use]
    pub fn headers(mut self, headers: HeaderPolicy) -> Self {
        self.headers = headers;
        self
    }

    /// Enables CORS with an explicit allowlist policy.
    ///
    /// CORS is disabled by default. See [`Cors`] for the allowlist builders and
    /// the wildcard/credentials rules.
    #[must_use]
    pub fn cors(mut self, cors: Cors) -> Self {
        self.cors = Some(cors);
        self
    }

    /// Disables CORS.
    #[must_use]
    pub fn disable_cors(mut self) -> Self {
        self.cors = None;
        self
    }

    /// Restricts accepted `Host` headers (or URI authorities) to this exact
    /// allowlist. Entries are trimmed and ASCII-lowercased; ports are part of
    /// the match (`api.example.com:8443` differs from `api.example.com`).
    ///
    /// An empty list allows any host and is intended only for local
    /// development and tests.
    #[must_use]
    pub fn allowed_hosts<I, S>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_hosts = hosts
            .into_iter()
            .map(|host| host.into().trim().to_ascii_lowercase())
            .filter(|host| !host.is_empty())
            .collect();
        self
    }

    /// Marks CIDR ranges as trusted reverse proxies.
    ///
    /// Forwarded headers are ignored completely unless the direct peer address
    /// belongs to one of these ranges. For a request from a trusted proxy:
    ///
    /// - `X-Forwarded-For` is walked from right to left, skipping addresses
    ///   inside trusted ranges. The first untrusted address is the client and
    ///   becomes the rate-limit key. Values prepended by the client on the left
    ///   are never reached, so spoofed entries cannot rotate the bucket.
    /// - `X-Forwarded-Proto` is used for HSTS only when exactly one header
    ///   carrying exactly one value (`http` or `https`) is present. Ambiguous,
    ///   multi-hop, or repeated values are ignored.
    /// - Malformed forwarding data falls back to the direct peer address, which
    ///   can only make limits stricter, never bypass them.
    ///
    /// - `Forwarded` (RFC 7239) is parsed when present and takes precedence
    ///   over `X-Forwarded-For` / `X-Forwarded-Proto`; malformed values fail
    ///   closed to the direct peer address.
    ///
    /// Only list proxies you control, and make sure they overwrite or strip
    /// forwarding headers from untrusted clients as appropriate.
    ///
    /// # Panics
    ///
    /// Panics if any entry is not valid CIDR notation (for example
    /// `10.0.0.0/8`, `192.168.1.10/32`, or `fd00::/8`).
    #[must_use]
    pub fn trusted_proxies<I, S>(self, networks: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.try_trusted_proxies(networks)
            .unwrap_or_else(|error| panic!("{error}"))
    }

    /// Fallible variant of [`Security::trusted_proxies`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if any entry is not valid CIDR notation.
    pub fn try_trusted_proxies<I, S>(mut self, networks: I) -> Result<Self, ConfigError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut proxies = Vec::new();
        for network in networks {
            let text = network.as_ref().trim();
            let parsed = text
                .parse::<IpNet>()
                .map_err(|_| ConfigError::new(format!("`{text}` is not valid CIDR notation")))?;
            proxies.push(parsed);
        }
        self.trusted_proxies = proxies;
        Ok(self)
    }

    /// Sets the maximum accepted request URI length in bytes.
    ///
    /// # Panics
    ///
    /// Panics if `bytes` is zero.
    #[must_use]
    pub fn max_uri_bytes(self, bytes: usize) -> Self {
        self.try_max_uri_bytes(bytes)
            .unwrap_or_else(|error| panic!("{error}"))
    }

    /// Fallible variant of [`Security::max_uri_bytes`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `bytes` is zero.
    pub fn try_max_uri_bytes(mut self, bytes: usize) -> Result<Self, ConfigError> {
        if bytes == 0 {
            return Err(ConfigError::new("max_uri_bytes must be positive"));
        }
        self.max_uri_bytes = bytes;
        Ok(self)
    }

    /// Sets the maximum number of request headers.
    ///
    /// # Panics
    ///
    /// Panics if `count` is zero.
    #[must_use]
    pub fn max_header_count(self, count: usize) -> Self {
        self.try_max_header_count(count)
            .unwrap_or_else(|error| panic!("{error}"))
    }

    /// Fallible variant of [`Security::max_header_count`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `count` is zero.
    pub fn try_max_header_count(mut self, count: usize) -> Result<Self, ConfigError> {
        if count == 0 {
            return Err(ConfigError::new("max_header_count must be positive"));
        }
        self.max_header_count = count;
        Ok(self)
    }

    /// Sets the maximum size of any single request header value in bytes.
    ///
    /// # Panics
    ///
    /// Panics if `bytes` is zero.
    #[must_use]
    pub fn max_header_value_bytes(self, bytes: usize) -> Self {
        self.try_max_header_value_bytes(bytes)
            .unwrap_or_else(|error| panic!("{error}"))
    }

    /// Fallible variant of [`Security::max_header_value_bytes`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `bytes` is zero.
    pub fn try_max_header_value_bytes(mut self, bytes: usize) -> Result<Self, ConfigError> {
        if bytes == 0 {
            return Err(ConfigError::new("max_header_value_bytes must be positive"));
        }
        self.max_header_value_bytes = bytes;
        Ok(self)
    }

    /// Sets the maximum request body size in bytes.
    ///
    /// The facade reads this value when finalizing the router and configures
    /// Axum's body limit with it.
    ///
    /// # Panics
    ///
    /// Panics if `bytes` is zero.
    #[must_use]
    pub fn max_body_bytes(self, bytes: usize) -> Self {
        self.try_max_body_bytes(bytes)
            .unwrap_or_else(|error| panic!("{error}"))
    }

    /// Fallible variant of [`Security::max_body_bytes`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `bytes` is zero.
    pub fn try_max_body_bytes(mut self, bytes: usize) -> Result<Self, ConfigError> {
        if bytes == 0 {
            return Err(ConfigError::new("max_body_bytes must be positive"));
        }
        self.max_body_bytes = bytes;
        Ok(self)
    }

    /// Returns the configured maximum request body size.
    #[must_use]
    pub fn max_body_bytes_limit(&self) -> usize {
        self.max_body_bytes
    }

    /// Sets the per-request timeout. Defaults to 30 seconds.
    ///
    /// # Panics
    ///
    /// Panics if `timeout` is zero.
    #[must_use]
    pub fn request_timeout(self, timeout: Duration) -> Self {
        self.try_request_timeout(timeout)
            .unwrap_or_else(|error| panic!("{error}"))
    }

    /// Fallible variant of [`Security::request_timeout`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `timeout` is zero.
    pub fn try_request_timeout(mut self, timeout: Duration) -> Result<Self, ConfigError> {
        if timeout.is_zero() {
            return Err(ConfigError::new("request_timeout must be positive"));
        }
        self.request_timeout = Some(timeout);
        Ok(self)
    }

    /// Disables the per-request timeout.
    ///
    /// Without a timeout, a slow handler can hold a connection and (if
    /// configured) a concurrency permit indefinitely. Prefer raising the
    /// timeout over disabling it.
    #[must_use]
    pub fn disable_request_timeout(mut self) -> Self {
        self.request_timeout = None;
        self
    }

    /// Limits how many requests may be processed concurrently.
    ///
    /// Requests that arrive when every permit is in use receive `503` with code
    /// `overloaded` and `Retry-After: 1`.
    ///
    /// # Panics
    ///
    /// Panics if `max` is zero.
    #[must_use]
    pub fn max_concurrency(self, max: usize) -> Self {
        self.try_max_concurrency(max)
            .unwrap_or_else(|error| panic!("{error}"))
    }

    /// Fallible variant of [`Security::max_concurrency`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `max` is zero.
    pub fn try_max_concurrency(mut self, max: usize) -> Result<Self, ConfigError> {
        if max == 0 {
            return Err(ConfigError::new("max_concurrency must be positive"));
        }
        self.concurrency = Some(Arc::new(Semaphore::new(max)));
        Ok(self)
    }

    /// Enables the in-memory per-peer rate limit.
    #[must_use]
    pub fn rate_limit(mut self, rate_limit: RateLimit) -> Self {
        self.rate_limit = Some(Arc::new(rate_limit));
        self
    }

    /// Enables a custom shared rate limiter such as
    /// [`RedisRateLimit`] (feature `redis`) for multi-instance deployments.
    #[must_use]
    pub fn rate_limiter(mut self, rate_limiter: Arc<dyn RateLimiter>) -> Self {
        self.rate_limit = Some(rate_limiter);
        self
    }

    /// Disables the rate limit.
    #[must_use]
    pub fn disable_rate_limit(mut self) -> Self {
        self.rate_limit = None;
        self
    }

    /// Returns configuration problems that make this policy unsuitable for an
    /// internet-facing production deployment.
    ///
    /// Currently reported:
    ///
    /// - `allowed_hosts` is empty (any `Host` header is accepted);
    /// - the request timeout is disabled;
    /// - no global rate limit is configured;
    /// - Content-Security-Policy or X-Content-Type-Options is disabled;
    /// - HSTS is disabled or has `max-age=0`;
    /// - HTTPS detection is not configured (`assume_https(true)` or
    ///   `trusted_proxies`), so HSTS would never be emitted.
    ///
    /// This is a production preflight. It does not replace review of TLS
    /// termination, docs exposure, secrets, authentication policy, or edge
    /// protections; see [`crate::Security::rate_limit`] for process-local
    /// limiter limits.
    #[must_use]
    pub fn production_issues(&self) -> Vec<&'static str> {
        let mut issues = Vec::new();
        if self.allowed_hosts.is_empty() {
            issues.push(
                "Security::allowed_hosts is empty; configure the hosts this service answers to",
            );
        }
        if self.request_timeout.is_none() {
            issues.push(
                "request timeout is disabled; enable Security::request_timeout for production",
            );
        }
        if self.rate_limit.is_none() {
            issues.push("rate limiting is disabled; configure Security::rate_limit for production");
        }
        if self.headers.content_security_policy.is_none() {
            issues.push(
                "Content-Security-Policy is disabled; configure HeaderPolicy::content_security_policy for production",
            );
        }
        if self.headers.x_content_type_options.is_none() {
            issues.push(
                "X-Content-Type-Options is disabled; configure HeaderPolicy::x_content_type_options to nosniff for production",
            );
        }
        if self
            .headers
            .hsts
            .as_ref()
            .is_none_or(|hsts| hsts.max_age_secs == 0)
        {
            issues.push(
                "HSTS is disabled or has max-age=0; configure HeaderPolicy::hsts for production",
            );
        }
        if !self.assume_https && self.trusted_proxies.is_empty() {
            issues.push(
                "HTTPS detection is not configured; set Security::assume_https(true) behind a TLS proxy or configure Security::trusted_proxies so HSTS is emitted",
            );
        }
        issues
    }

    /// Treats every request as HTTPS for HSTS purposes.
    ///
    /// Use this when Sefir runs behind a TLS-terminating proxy that clients
    /// cannot bypass and which does not provide a usable
    /// `X-Forwarded-Proto`. Prefer [`Security::trusted_proxies`] when the proxy
    /// sets that header, because it avoids sending HSTS on any plain-HTTP path
    /// that reaches the application directly.
    #[must_use]
    pub fn assume_https(mut self, assume: bool) -> Self {
        self.assume_https = assume;
        self
    }
}

/// Axum middleware entry point used by the Sefir facade.
///
/// This function is public so custom router assemblies can apply the same
/// policy with `axum::middleware::from_fn_with_state(security, middleware)`.
/// Most applications should use `App::security(...)` instead.
pub async fn middleware(
    State(security): State<Security>,
    request: Request,
    next: Next,
) -> Response {
    let direct_peer = direct_peer(&request);
    let peer_trusted =
        direct_peer.is_some_and(|peer| is_trusted_proxy(&security.trusted_proxies, peer));
    let forwarded_https = if request.headers().contains_key("forwarded") {
        forwarded::forwarded_header_proto_is_https(request.headers())
    } else {
        forwarded_proto_is_https(request.headers())
    };
    let is_https = security.assume_https
        || request.uri().scheme_str() == Some("https")
        || (peer_trusted && forwarded_https);
    let client_ip = direct_peer.map(|peer| {
        if peer_trusted {
            forwarded::resolve_client_ip(request.headers(), peer, &security.trusted_proxies)
        } else {
            peer
        }
    });
    let mut request = request;
    if let Some(ip) = client_ip {
        request.extensions_mut().insert(ClientIp::new(ip));
    }
    let mut response = enforce(&security, request, next, client_ip).await;
    headers::apply_headers(&security.headers, &mut response, is_https);
    response
}

async fn enforce(
    security: &Security,
    request: Request,
    next: Next,
    client_ip: Option<IpAddr>,
) -> Response {
    if request.uri().to_string().len() > security.max_uri_bytes {
        return problem(
            StatusCode::URI_TOO_LONG,
            "uri_too_long",
            "The request URI is too long.",
        );
    }

    if request.headers().len() > security.max_header_count
        || request
            .headers()
            .iter()
            .any(|(_, value)| value.len() > security.max_header_value_bytes)
    {
        return problem(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "headers_too_large",
            "The request headers are too large.",
        );
    }

    let mut encodings = request.headers().get_all(header::CONTENT_ENCODING).iter();
    if let Some(first) = encodings.next() {
        let identity_only = encodings.next().is_none()
            && first.to_str().is_ok_and(|value| {
                let value = value.trim();
                value.is_empty() || value.eq_ignore_ascii_case("identity")
            });
        if !identity_only {
            return problem(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported_content_encoding",
                "Compressed request bodies are not supported; use Content-Encoding: identity.",
            );
        }
    }

    if !security.allowed_hosts.is_empty() && !host_is_allowed(&security.allowed_hosts, &request) {
        return problem(
            StatusCode::BAD_REQUEST,
            "invalid_host",
            "The request host is not allowed.",
        );
    }

    let origin = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let is_preflight = request.method() == Method::OPTIONS
        && request
            .headers()
            .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);

    let rate_headers = match &security.rate_limit {
        Some(limiter) => match limiter.check(client_ip).await {
            Ok(decision) if decision.allowed => Some(decision),
            Ok(decision) => {
                let mut response = problem(
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate_limited",
                    "Too many requests. Please retry later.",
                );
                insert_rate_headers(
                    response.headers_mut(),
                    decision.limit,
                    0,
                    decision.reset_after_secs,
                );
                insert_seconds(
                    response.headers_mut(),
                    HeaderName::from_static("retry-after"),
                    decision.reset_after_secs,
                );
                return response;
            }
            Err(error) => {
                tracing::error!(%error, "rate limiter backend failed; failing closed");
                return problem(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "rate_limit_unavailable",
                    "Rate limiting is temporarily unavailable. Please retry later.",
                );
            }
        },
        None => None,
    };

    if is_preflight && let (Some(cors), Some(origin)) = (&security.cors, origin.as_deref()) {
        let mut response = cors.preflight(origin, request.headers());
        if let Some(info) = rate_headers {
            insert_rate_headers(
                response.headers_mut(),
                info.limit,
                info.remaining,
                info.reset_after_secs,
            );
        }
        return response;
    }

    let _permit = match &security.concurrency {
        Some(semaphore) => match Arc::clone(semaphore).try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => {
                let mut response = problem(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "overloaded",
                    "The server is busy. Please retry later.",
                );
                response
                    .headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
                return response;
            }
        },
        None => None,
    };

    let mut response = match security.request_timeout {
        Some(timeout) => match tokio::time::timeout(timeout, next.run(request)).await {
            Ok(response) => response,
            Err(_) => {
                tracing::warn!(
                    timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
                    "request timed out"
                );
                problem(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "request_timeout",
                    "The request did not complete in time.",
                )
            }
        },
        None => next.run(request).await,
    };

    if let (Some(cors), Some(origin)) = (&security.cors, origin.as_deref()) {
        cors.apply_actual(response.headers_mut(), origin);
    }

    if let Some(info) = rate_headers {
        insert_rate_headers(
            response.headers_mut(),
            info.limit,
            info.remaining,
            info.reset_after_secs,
        );
    }

    response
}

fn direct_peer(request: &Request) -> Option<IpAddr> {
    request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|connect_info| connect_info.0.ip().to_canonical())
}

fn is_trusted_proxy(trusted_proxies: &[IpNet], peer: IpAddr) -> bool {
    trusted_proxies
        .iter()
        .any(|network| network.contains(&peer))
}

/// Returns `true` only for a single, unambiguous `X-Forwarded-Proto: https`.
/// Comma-separated or repeated values are ignored.
fn forwarded_proto_is_https(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all("x-forwarded-proto").iter();
    let Some(value) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Ok(value) = value.to_str() else {
        return false;
    };
    let value = value.trim();
    !value.contains(',') && value.eq_ignore_ascii_case("https")
}

fn host_is_allowed(allowed_hosts: &[String], request: &Request) -> bool {
    let header_host = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(str::trim);
    let host = header_host.or_else(|| {
        request
            .uri()
            .authority()
            .map(|authority| authority.as_str())
    });
    let Some(host) = host else {
        return false;
    };
    if host
        .bytes()
        .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
    {
        return false;
    }
    let host = host.to_ascii_lowercase();
    allowed_hosts.iter().any(|allowed| allowed == &host)
}

fn problem(status: StatusCode, code: &'static str, detail: &'static str) -> Response {
    ApiError::new(status, code, detail).into_response()
}

fn insert_rate_headers(headers: &mut HeaderMap, limit: u32, remaining: u32, reset_after_secs: u64) {
    insert_number(
        headers,
        HeaderName::from_static("x-ratelimit-limit"),
        u64::from(limit),
    );
    insert_number(
        headers,
        HeaderName::from_static("x-ratelimit-remaining"),
        u64::from(remaining),
    );
    insert_seconds(
        headers,
        HeaderName::from_static("x-ratelimit-reset"),
        reset_after_secs,
    );
}

fn insert_number(headers: &mut HeaderMap, name: HeaderName, value: u64) {
    if let Ok(parsed) = HeaderValue::from_str(&value.to_string()) {
        headers.insert(name, parsed);
    }
}

fn insert_seconds(headers: &mut HeaderMap, name: HeaderName, seconds: u64) {
    insert_number(headers, name, seconds.max(1));
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::extract::ConnectInfo;
    use axum::routing::get;
    use http::{Method, Request, StatusCode, header};
    use serde_json::Value;
    use tokio::sync::Notify;
    use tower::ServiceExt;

    use super::*;

    async fn ok() -> &'static str {
        "ok"
    }

    fn app(security: Security) -> Router {
        Router::new()
            .route("/ok", get(ok))
            .layer(axum::middleware::from_fn_with_state(security, middleware))
    }

    async fn send(app: &Router, request: Request<Body>) -> (StatusCode, HeaderMap, Value) {
        let response = app
            .clone()
            .oneshot(request)
            .await
            .expect("router is infallible");
        let status = response.status();
        let headers = response.headers().clone();
        let body = to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("body collects");
        let json = serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null);
        (status, headers, json)
    }

    fn get_ok() -> Request<Body> {
        Request::builder()
            .uri("/ok")
            .header(header::HOST, "api.example.com")
            .body(Body::empty())
            .expect("request")
    }

    #[test]
    fn fallible_security_builders_validate_configuration() {
        assert!(Security::new().try_trusted_proxies(["not-a-cidr"]).is_err());
        assert!(Security::new().try_max_uri_bytes(0).is_err());
        assert!(Security::new().try_max_header_count(0).is_err());
        assert!(Security::new().try_max_header_value_bytes(0).is_err());
        assert!(Security::new().try_max_body_bytes(0).is_err());
        assert!(Security::new().try_request_timeout(Duration::ZERO).is_err());
        assert!(Security::new().try_max_concurrency(0).is_err());
        assert!(RateLimit::try_new(0, Duration::from_secs(1)).is_err());
        assert!(RateLimit::try_new(1, Duration::ZERO).is_err());
        assert!(
            Security::new()
                .try_trusted_proxies(["10.0.0.0/8"])
                .and_then(|security| security.try_max_body_bytes(1024))
                .and_then(|security| security.try_request_timeout(Duration::from_secs(1)))
                .and_then(|security| security.try_max_concurrency(4))
                .is_ok()
        );
        assert!(RateLimit::try_new(10, Duration::from_secs(1)).is_ok());
    }

    #[tokio::test]
    async fn default_security_headers_are_added() {
        let (status, headers, _) = send(&app(Security::new()), get_ok()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(headers["x-frame-options"], "DENY");
        assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
        assert_eq!(
            headers[header::CONTENT_SECURITY_POLICY],
            "frame-ancestors 'none'"
        );
        assert_eq!(headers["cross-origin-opener-policy"], "same-origin");
        assert_eq!(headers["cross-origin-resource-policy"], "same-origin");
        assert!(!headers.contains_key(header::STRICT_TRANSPORT_SECURITY));
    }

    #[tokio::test]
    async fn hsts_is_only_emitted_for_https_requests() {
        let headers = HeaderPolicy {
            hsts: Some(Hsts::new(Duration::from_secs(31_536_000)).include_subdomains(true)),
            ..HeaderPolicy::default()
        };

        let plain = app(Security::new().headers(headers.clone()));
        let (_, plain_headers, _) = send(&plain, get_ok()).await;
        assert!(!plain_headers.contains_key(header::STRICT_TRANSPORT_SECURITY));

        let https = app(Security::new().headers(headers).assume_https(true));
        let (_, https_headers, _) = send(&https, get_ok()).await;
        assert_eq!(
            https_headers[header::STRICT_TRANSPORT_SECURITY],
            "max-age=31536000; includeSubDomains"
        );
    }

    #[tokio::test]
    async fn host_allowlist_rejects_unlisted_hosts() {
        let app = app(Security::new().allowed_hosts(["API.Example.com", "api.example.com:8443"]));

        let (status, headers, _problem) = send(&app, get_ok()).await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.contains_key("x-content-type-options"));

        let wrong = Request::builder()
            .uri("/ok")
            .header(header::HOST, "evil.example.net")
            .body(Body::empty())
            .expect("request");
        let (status, headers, problem) = send(&app, wrong).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(problem["code"], "invalid_host");
        assert!(headers.contains_key("x-frame-options"));

        let missing_host = Request::builder()
            .uri("/ok")
            .body(Body::empty())
            .expect("request");
        let (status, _, problem) = send(&app, missing_host).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(problem["code"], "invalid_host");
    }

    #[tokio::test]
    async fn oversized_uri_and_headers_are_rejected_with_problem_details() {
        let app = app(Security::new()
            .max_uri_bytes(16)
            .max_header_count(3)
            .max_header_value_bytes(8));

        let long_uri = Request::builder()
            .uri("/ok/this-path-is-far-too-long")
            .body(Body::empty())
            .expect("request");
        let (status, _, problem) = send(&app, long_uri).await;
        assert_eq!(status, StatusCode::URI_TOO_LONG);
        assert_eq!(problem["code"], "uri_too_long");

        let long_value = Request::builder()
            .uri("/ok")
            .header("x-custom", "this-value-is-too-long")
            .body(Body::empty())
            .expect("request");
        let (status, _, problem) = send(&app, long_value).await;
        assert_eq!(status, StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
        assert_eq!(problem["code"], "headers_too_large");

        let mut too_many = Request::builder()
            .uri("/ok")
            .body(Body::empty())
            .expect("request");
        for index in 0..5 {
            too_many.headers_mut().insert(
                HeaderName::from_bytes(format!("x-{index}").as_bytes()).expect("name"),
                HeaderValue::from_static("a"),
            );
        }
        let (status, _, problem) = send(&app, too_many).await;
        assert_eq!(status, StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
        assert_eq!(problem["code"], "headers_too_large");
    }

    #[tokio::test]
    async fn rate_limit_returns_429_with_retry_headers_and_security_headers() {
        let security = Security::new().rate_limit(RateLimit::new(2, Duration::from_secs(60)));
        let app = app(security);

        for remaining in [1, 0] {
            let (status, headers, _) = send(&app, get_ok()).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(headers["x-ratelimit-limit"], "2");
            assert_eq!(headers["x-ratelimit-remaining"], remaining.to_string());
            assert!(headers.contains_key("x-ratelimit-reset"));
        }

        let (status, headers, problem) = send(&app, get_ok()).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(problem["code"], "rate_limited");
        assert_eq!(headers["x-ratelimit-remaining"], "0");
        let retry_after = headers[header::RETRY_AFTER]
            .to_str()
            .expect("ascii")
            .parse::<u64>()
            .expect("seconds");
        assert!((1..=60).contains(&retry_after));
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");

        // A different direct peer gets its own bucket.
        let mut other_peer = get_ok();
        other_peer
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([203, 0, 113, 9], 4444))));
        let (status, _, _) = send(&app, other_peer).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn cors_preflight_and_actual_requests_follow_the_allowlist() {
        let cors = Cors::new()
            .allow_origin("https://app.example.com")
            .allow_methods(["GET", "POST"])
            .allow_headers(["content-type", "x-api-key"])
            .allow_credentials(true)
            .expose_headers(["x-request-id"])
            .max_age(Duration::from_secs(300));
        let app = app(Security::new().cors(cors));

        // Allowed preflight never reaches the handler and returns 204 + headers.
        let preflight = Request::builder()
            .method(Method::OPTIONS)
            .uri("/ok")
            .header(header::ORIGIN, "https://app.example.com")
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .header(
                header::ACCESS_CONTROL_REQUEST_HEADERS,
                "content-type, X-API-Key",
            )
            .body(Body::empty())
            .expect("request");
        let (status, headers, _) = send(&app, preflight).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(
            headers[header::ACCESS_CONTROL_ALLOW_ORIGIN],
            "https://app.example.com"
        );
        assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_CREDENTIALS], "true");
        assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_METHODS], "GET, POST");
        assert_eq!(
            headers[header::ACCESS_CONTROL_ALLOW_HEADERS],
            "content-type, x-api-key"
        );
        assert_eq!(headers[header::ACCESS_CONTROL_MAX_AGE], "300");
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(headers[header::VARY], "Origin");

        // Disallowed origin, method and header each fail closed with 403.
        let bad_origin = Request::builder()
            .method(Method::OPTIONS)
            .uri("/ok")
            .header(header::ORIGIN, "https://evil.example.net")
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .body(Body::empty())
            .expect("request");
        let (status, _, problem) = send(&app, bad_origin).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(problem["code"], "cors_origin_denied");

        let bad_method = Request::builder()
            .method(Method::OPTIONS)
            .uri("/ok")
            .header(header::ORIGIN, "https://app.example.com")
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "DELETE")
            .body(Body::empty())
            .expect("request");
        let (status, _, problem) = send(&app, bad_method).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(problem["code"], "cors_method_denied");

        let bad_header = Request::builder()
            .method(Method::OPTIONS)
            .uri("/ok")
            .header(header::ORIGIN, "https://app.example.com")
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "x-not-allowed")
            .body(Body::empty())
            .expect("request");
        let (status, _, problem) = send(&app, bad_header).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(problem["code"], "cors_headers_denied");

        // Actual cross-origin request gets allow/expose headers and Vary.
        let actual = Request::builder()
            .uri("/ok")
            .header(header::ORIGIN, "https://app.example.com")
            .body(Body::empty())
            .expect("request");
        let (status, headers, _) = send(&app, actual).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers[header::ACCESS_CONTROL_ALLOW_ORIGIN],
            "https://app.example.com"
        );
        assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_CREDENTIALS], "true");
        assert_eq!(
            headers[header::ACCESS_CONTROL_EXPOSE_HEADERS],
            "x-request-id"
        );
        assert_eq!(headers[header::VARY], "Origin");

        // An unlisted origin gets no allow headers, but the response still
        // varies by Origin and is safe to cache only per origin.
        let denied_actual = Request::builder()
            .uri("/ok")
            .header(header::ORIGIN, "https://evil.example.net")
            .body(Body::empty())
            .expect("request");
        let (status, headers, _) = send(&app, denied_actual).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!headers.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
        assert_eq!(headers[header::VARY], "Origin");
    }

    #[tokio::test]
    async fn cors_wildcard_omits_credentials_and_echoes_star() {
        let app = app(Security::new().cors(Cors::new().allow_any_origin()));
        let request = Request::builder()
            .uri("/ok")
            .header(header::ORIGIN, "https://any.example")
            .body(Body::empty())
            .expect("request");
        let (status, headers, _) = send(&app, request).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
        assert!(!headers.contains_key(header::ACCESS_CONTROL_ALLOW_CREDENTIALS));
    }

    fn proxied_request(peer: [u8; 4], forwarded_for: &'static str) -> Request<Body> {
        let mut request = get_ok();
        request
            .headers_mut()
            .insert("x-forwarded-for", HeaderValue::from_static(forwarded_for));
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((peer, 12345))));
        request
    }

    #[tokio::test]
    async fn forwarded_headers_from_untrusted_peers_are_ignored() {
        let security = Security::new().rate_limit(RateLimit::new(1, Duration::from_secs(60)));
        let app = app(security);

        let first = proxied_request([203, 0, 113, 5], "198.51.100.10");
        let (status, _, _) = send(&app, first).await;
        assert_eq!(status, StatusCode::OK);

        // Rotating the spoofed header does not create a new bucket because the
        // direct peer is not a trusted proxy.
        let second = proxied_request([203, 0, 113, 5], "198.51.100.11");
        let (status, _, problem) = send(&app, second).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(problem["code"], "rate_limited");
    }

    #[tokio::test]
    async fn trusted_proxy_forwarded_for_is_walked_right_to_left() {
        let security = Security::new()
            .trusted_proxies(["10.0.0.0/8"])
            .rate_limit(RateLimit::new(1, Duration::from_secs(60)));
        let app = app(security);

        // Direct peer 10.0.0.5 is trusted; 10.0.0.4 is the previous trusted
        // hop, and 198.51.100.10 is the client.
        let (status, _, _) = send(
            &app,
            proxied_request([10, 0, 0, 5], "198.51.100.10, 10.0.0.4"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        // A value prepended by the client sits to the left of the real client
        // address and must not change the rate-limit bucket.
        let (status, _, problem) = send(
            &app,
            proxied_request([10, 0, 0, 5], "1.2.3.4, 198.51.100.10, 10.0.0.4"),
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(problem["code"], "rate_limited");

        // A different real client behind the same proxy gets its own bucket.
        let (status, _, _) = send(
            &app,
            proxied_request([10, 0, 0, 5], "198.51.100.11, 10.0.0.4"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        // Malformed forwarding data falls back to the direct peer address,
        // which is a stricter bucket shared by all such requests.
        let (status, _, _) = send(&app, proxied_request([10, 0, 0, 5], "not-an-ip")).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, problem) = send(&app, proxied_request([10, 0, 0, 5], "not-an-ip")).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(problem["code"], "rate_limited");
    }

    #[tokio::test]
    async fn hsts_uses_forwarded_proto_only_from_trusted_peers_with_one_value() {
        let headers = HeaderPolicy {
            hsts: Some(Hsts::new(Duration::from_secs(31_536_000))),
            ..HeaderPolicy::default()
        };
        let app = app(Security::new()
            .headers(headers)
            .trusted_proxies(["10.0.0.0/8", "fd00::/8"]));

        let trusted_https = |value: &'static str| {
            let mut request = get_ok();
            request
                .headers_mut()
                .insert("x-forwarded-proto", HeaderValue::from_static(value));
            request
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([10, 0, 0, 5], 12345))));
            request
        };

        let (status, response_headers, _) = send(&app, trusted_https("https")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            response_headers[header::STRICT_TRANSPORT_SECURITY],
            "max-age=31536000"
        );

        let (_, response_headers, _) = send(&app, trusted_https("http")).await;
        assert!(!response_headers.contains_key(header::STRICT_TRANSPORT_SECURITY));

        // Multi-hop and comma-separated values are ambiguous, so they are ignored.
        let (_, response_headers, _) = send(&app, trusted_https("https, http")).await;
        assert!(!response_headers.contains_key(header::STRICT_TRANSPORT_SECURITY));

        let mut repeated = get_ok();
        repeated
            .headers_mut()
            .append("x-forwarded-proto", HeaderValue::from_static("http"));
        repeated
            .headers_mut()
            .append("x-forwarded-proto", HeaderValue::from_static("https"));
        repeated
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([10, 0, 0, 5], 12345))));
        let (_, response_headers, _) = send(&app, repeated).await;
        assert!(!response_headers.contains_key(header::STRICT_TRANSPORT_SECURITY));

        // An untrusted peer cannot enable HSTS by sending the header itself.
        let mut untrusted = get_ok();
        untrusted
            .headers_mut()
            .insert("x-forwarded-proto", HeaderValue::from_static("https"));
        untrusted
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([203, 0, 113, 5], 12345))));
        let (_, response_headers, _) = send(&app, untrusted).await;
        assert!(!response_headers.contains_key(header::STRICT_TRANSPORT_SECURITY));

        // IPv6 trusted proxies are canonicalized and matched too.
        let mut ipv6_proxy = get_ok();
        ipv6_proxy
            .headers_mut()
            .insert("x-forwarded-proto", HeaderValue::from_static("https"));
        ipv6_proxy
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((
                [0xfd00, 0, 0, 0, 0, 0, 0, 1],
                12345,
            ))));
        let (_, response_headers, _) = send(&app, ipv6_proxy).await;
        assert_eq!(
            response_headers[header::STRICT_TRANSPORT_SECURITY],
            "max-age=31536000"
        );
    }

    #[derive(Debug)]
    struct FailingLimiter;

    #[async_trait::async_trait]
    impl RateLimiter for FailingLimiter {
        async fn check(&self, _key: Option<IpAddr>) -> Result<RateLimitDecision, RateLimitError> {
            Err(RateLimitError::new("backend down"))
        }
    }

    #[tokio::test]
    async fn rate_limiter_backend_failure_fails_closed_with_503() {
        let app = app(Security::new().rate_limiter(Arc::new(FailingLimiter)));
        let (status, headers, problem) = send(&app, get_ok()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(problem["code"], "rate_limit_unavailable");
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    }

    #[tokio::test]
    async fn custom_rate_limiter_decisions_are_enforced() {
        let limiter = RateLimit::new(1, Duration::from_secs(60));
        let app = app(Security::new().rate_limiter(Arc::new(limiter)));
        let (status, _, _) = send(&app, get_ok()).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, problem) = send(&app, get_ok()).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(problem["code"], "rate_limited");
    }

    #[tokio::test]
    async fn slow_handlers_time_out_with_503_and_security_headers() {
        async fn slow() -> &'static str {
            tokio::time::sleep(Duration::from_millis(200)).await;
            "late"
        }
        let app =
            Router::new()
                .route("/ok", get(slow))
                .layer(axum::middleware::from_fn_with_state(
                    Security::new().request_timeout(Duration::from_millis(20)),
                    middleware,
                ));

        let (status, headers, problem) = send(&app, get_ok()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(problem["code"], "request_timeout");
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    }

    #[derive(Clone)]
    struct Gate {
        entered: Arc<Notify>,
        release: Arc<Notify>,
    }

    async fn gated(State(gate): State<Gate>) -> &'static str {
        gate.entered.notify_one();
        gate.release.notified().await;
        "done"
    }

    #[tokio::test]
    async fn concurrency_cap_rejects_excess_in_flight_requests() {
        let gate = Gate {
            entered: Arc::new(Notify::new()),
            release: Arc::new(Notify::new()),
        };
        let app = Router::new()
            .route("/ok", get(gated))
            .with_state(gate.clone())
            .layer(axum::middleware::from_fn_with_state(
                Security::new().max_concurrency(1),
                middleware,
            ));

        let first_app = app.clone();
        let first = tokio::spawn(async move { send(&first_app, get_ok()).await });
        gate.entered.notified().await;

        let (status, headers, problem) = send(&app, get_ok()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(problem["code"], "overloaded");
        assert_eq!(headers[header::RETRY_AFTER], "1");
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");

        gate.release.notify_one();
        let (status, _, _) = first.await.expect("first request task");
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn compressed_request_bodies_are_rejected_with_415() {
        async fn echo(body: String) -> String {
            body
        }
        let router = Router::new()
            .route("/echo", axum::routing::post(echo))
            .layer(axum::middleware::from_fn_with_state(
                Security::new(),
                middleware,
            ));
        let gzip = Request::builder()
            .method(Method::POST)
            .uri("/echo")
            .header(header::HOST, "api.example.com")
            .header(header::CONTENT_ENCODING, "gzip")
            .body(Body::from("not really gzip"))
            .expect("request");
        let (status, _, body) = send(&router, gzip).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(body["code"], "unsupported_content_encoding");

        let multiple = Request::builder()
            .method(Method::POST)
            .uri("/echo")
            .header(header::HOST, "api.example.com")
            .header(header::CONTENT_ENCODING, "identity")
            .header(header::CONTENT_ENCODING, "gzip")
            .body(Body::from("x"))
            .expect("request");
        let (status, _, _) = send(&router, multiple).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

        let identity = Request::builder()
            .method(Method::POST)
            .uri("/echo")
            .header(header::HOST, "api.example.com")
            .header(header::CONTENT_ENCODING, "identity")
            .body(Body::from("plain"))
            .expect("request");
        let (status, _, _) = send(&router, identity).await;
        assert_eq!(status, StatusCode::OK);
    }
}
