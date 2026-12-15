//! SSRF-resistant outbound HTTP client (requires the `client` feature).
//!
//! The client is intentionally narrow: HTTPS by default, standard ports only,
//! no userinfo in URLs, no proxy environment variables, no automatic
//! redirects, and every destination (including each redirect hop) is resolved
//! and checked before a connection is made.
//!
//! # How destination checks work
//!
//! 1. Parse the URL, reject userinfo, and enforce scheme, host allowlist, and
//!    port allowlist.
//! 2. Resolve the hostname once. Every resolved address must be public; a
//!    single private, loopback, link-local, metadata, documentation, NAT64, or
//!    other special-use address rejects the request. IPv4-mapped IPv6
//!    addresses are canonicalized before classification.
//! 3. Pin the verified address for the HTTP client with `.resolve(host, addr)`
//!    so the system resolver is not consulted again for that hop. This closes
//!    the DNS-rebinding window between validation and connection.
//! 4. Follow redirects manually, repeating all checks for every new URL, and
//!    cap redirect count, elapsed time, and response bytes.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use http::{HeaderMap, Method, StatusCode, header};
use reqwest::Url;
use reqwest::redirect::Policy;
use serde::Serialize;
use url::form_urlencoded;

const DEFAULT_MAX_REDIRECTS: usize = 3;
const DEFAULT_MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_PORTS: [u16; 2] = [80, 443];
const USER_AGENT: &str = concat!("sefir-safe-http/", env!("CARGO_PKG_VERSION"));

/// A response returned by [`SafeHttpClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeResponse {
    /// Final HTTP status code (redirects are followed manually).
    pub status: StatusCode,
    /// Response headers from the final hop.
    pub headers: HeaderMap,
    /// Response body, capped at the configured limit.
    pub body: Vec<u8>,
}

impl SafeResponse {
    /// Returns the body decoded as UTF-8, replacing invalid sequences.
    #[must_use]
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Errors returned by [`SafeHttpClient`].
///
/// Variants describe why a request was rejected or failed. Several variants
/// intentionally omit internal details (for example the resolved address) so
/// the error can be logged without leaking internal network information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafeHttpError {
    /// The input was not an absolute, parseable URL.
    InvalidUrl,
    /// The URL scheme is not allowed (`https`, or `http` when explicitly allowed).
    SchemeNotAllowed,
    /// The destination port is not in the allowlist.
    PortNotAllowed(u16),
    /// The hostname is not in the configured host allowlist.
    HostNotAllowed,
    /// The URL contained a username or password.
    UserInfoNotAllowed,
    /// The hostname could not be resolved.
    DnsResolutionFailed,
    /// The destination resolved to, or was, a non-public address.
    BlockedAddress,
    /// The redirect limit was reached.
    RedirectLimitExceeded {
        /// Maximum number of redirects that were allowed.
        max: usize,
    },
    /// The `Location` header on a redirect was missing, invalid, or unparseable.
    InvalidRedirect,
    /// The response body exceeded the configured byte limit.
    ResponseTooLarge {
        /// Maximum number of response bytes allowed.
        limit: usize,
    },
    /// The request body could not be serialized to JSON.
    Body(String),
    /// The underlying HTTP client failed (connection, TLS, protocol, or timeout).
    Http(String),
}

impl fmt::Display for SafeHttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl => f.write_str("URL is not valid"),
            Self::SchemeNotAllowed => f.write_str("URL scheme is not allowed"),
            Self::PortNotAllowed(port) => write!(f, "port {port} is not allowed"),
            Self::HostNotAllowed => f.write_str("host is not allowed"),
            Self::UserInfoNotAllowed => f.write_str("credentials in URLs are not allowed"),
            Self::DnsResolutionFailed => f.write_str("hostname could not be resolved"),
            Self::BlockedAddress => f.write_str("destination address is not allowed"),
            Self::RedirectLimitExceeded { max } => {
                write!(f, "redirect limit exceeded (maximum {max})")
            }
            Self::InvalidRedirect => f.write_str("redirect target is invalid"),
            Self::ResponseTooLarge { limit } => {
                write!(f, "response body exceeds the {limit} byte limit")
            }
            Self::Body(message) => write!(f, "request body could not be serialized: {message}"),
            Self::Http(message) => write!(f, "HTTP request failed: {message}"),
        }
    }
}

impl std::error::Error for SafeHttpError {}

/// Returns `true` when `ip` is a globally routable unicast address suitable for
/// outbound requests.
///
/// IPv4-mapped IPv6 addresses are converted to IPv4 before classification.
/// Loopback, private, shared (CGNAT), link-local (including cloud metadata),
/// documentation, benchmarking, multicast, broadcast, reserved, unspecified,
/// unique-local, NAT64, 6to4, Teredo, ORCHID, and other special-use ranges are
/// rejected. IPv6 is accepted only from global unicast `2000::/3` minus known
/// special-use prefixes.
#[must_use]
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ipv4) => is_public_ipv4(ipv4),
        IpAddr::V6(ipv6) => is_public_ipv6(ipv6),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    if a == 0 || a == 10 || a == 127 {
        return false;
    }
    if a == 100 && (64..=127).contains(&b) {
        return false; // 100.64.0.0/10 shared address space (CGNAT)
    }
    if a == 169 && b == 254 {
        return false; // link-local, including 169.254.169.254 metadata
    }
    if a == 172 && (16..=31).contains(&b) {
        return false; // 172.16.0.0/12
    }
    if a == 192 && b == 0 && (c == 0 || c == 2) {
        return false; // 192.0.0.0/24 IETF protocol assignments, 192.0.2.0/24 TEST-NET-1
    }
    if a == 192 && b == 168 {
        return false; // 192.168.0.0/16
    }
    if a == 192 && b == 88 && c == 99 {
        return false; // 192.88.99.0/24 6to4 relay anycast
    }
    if a == 198 && (b == 18 || b == 19) {
        return false; // 198.18.0.0/15 benchmarking
    }
    if a == 198 && b == 51 && c == 100 {
        return false; // 198.51.100.0/24 TEST-NET-2
    }
    if a == 203 && b == 0 && c == 113 {
        return false; // 203.0.113.0/24 TEST-NET-3
    }
    if a >= 224 {
        return false; // multicast 224.0.0.0/4, reserved 240.0.0.0/4, broadcast
    }
    true
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    // Accept only global unicast 2000::/3.
    if segments[0] & 0xe000 != 0x2000 {
        return false;
    }
    match segments[0] {
        0x2001 => {
            // Teredo 2001::/32.
            if segments[1] == 0x0000 {
                return false;
            }
            // 2001:2::/48 benchmarking.
            if segments[1] == 0x0002 && segments[2] == 0x0000 {
                return false;
            }
            // ORCHID 2001:10::/28 and ORCHIDv2 2001:20::/28.
            if (segments[1] & 0xfff0) == 0x0010 || (segments[1] & 0xfff0) == 0x0020 {
                return false;
            }
            // 2001:db8::/32 documentation.
            if segments[1] == 0x0db8 {
                return false;
            }
            true
        }
        // 6to4 2002::/16 (can embed private IPv4).
        0x2002 => false,
        // 3fff::/20 documentation (RFC 9637).
        0x3fff => (segments[1] & 0xf000) != 0x0000,
        _ => true,
    }
}

#[derive(Debug, Clone)]
struct ClientConfig {
    allow_http: bool,
    allow_private_networks: bool,
    allowed_hosts: Vec<String>,
    allowed_ports: Vec<u16>,
    max_redirects: usize,
    max_response_bytes: usize,
    timeout: Duration,
    connect_timeout: Duration,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            allow_http: false,
            allow_private_networks: false,
            allowed_hosts: Vec::new(),
            allowed_ports: DEFAULT_PORTS.to_vec(),
            max_redirects: DEFAULT_MAX_REDIRECTS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            timeout: DEFAULT_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        }
    }
}

/// An SSRF-resistant HTTP client for outbound calls to external services.
///
/// Defaults:
///
/// | Setting | Default |
/// |---|---|
/// | Schemes | `https` only (`http` requires [`SafeHttpClient::allow_http`]) |
/// | Ports | `443` and `80` (still gated by scheme) |
/// | Host allowlist | empty (any public host) |
/// | Destination addresses | public addresses only |
/// | Redirects | up to 3, each re-validated |
/// | Response size | 2 MiB |
/// | Timeout | 10 seconds (connect timeout 5 seconds) |
/// | Proxies | all proxy settings disabled, including environment variables |
///
/// Each hop builds a fresh client with the validated address pinned, so the
/// system resolver is not asked again for that hop. Pooling is therefore not
/// reused across calls; correctness is prioritized over connection reuse in
/// this release.
///
/// # Examples
///
/// ```
/// use sefir_security::SafeHttpClient;
///
/// let client = SafeHttpClient::new()
///     .allowed_hosts(["api.stripe.com", "api.github.com"])
///     .max_response_bytes(512 * 1024)
///     .timeout(std::time::Duration::from_secs(5));
/// # let _ = client;
/// ```
#[derive(Debug, Clone)]
pub struct SafeHttpClient {
    config: Arc<ClientConfig>,
}

impl Default for SafeHttpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl SafeHttpClient {
    /// Creates a client with the secure defaults described on the type.
    #[must_use]
    pub fn new() -> Self {
        Self {
            config: Arc::new(ClientConfig::default()),
        }
    }

    fn config_mut(&mut self) -> &mut ClientConfig {
        Arc::make_mut(&mut self.config)
    }

    /// Allows plain `http://` URLs. Without this, only `https` is accepted.
    #[must_use]
    pub fn allow_http(mut self, allow: bool) -> Self {
        self.config_mut().allow_http = allow;
        self
    }

    /// Allows destinations that resolve to private, loopback, link-local, or
    /// other special-use addresses.
    ///
    /// This disables the core SSRF protection and should be used only for
    /// controlled internal networks or tests. Host and port allowlists are
    /// still enforced.
    #[must_use]
    pub fn allow_private_networks(mut self, allow: bool) -> Self {
        self.config_mut().allow_private_networks = allow;
        self
    }

    /// Restricts requests to this exact host allowlist (compared
    /// case-insensitively, without brackets around IPv6 literals).
    ///
    /// Redirect targets are checked against the same list. An empty list
    /// allows any host that passes destination-address checks.
    #[must_use]
    pub fn allowed_hosts<I, S>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.config_mut().allowed_hosts = hosts
            .into_iter()
            .map(|host| {
                host.as_ref()
                    .trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_ascii_lowercase()
            })
            .filter(|host| !host.is_empty())
            .collect();
        self
    }

    /// Replaces the allowed destination ports.
    ///
    /// # Panics
    ///
    /// Panics if the list is empty.
    #[must_use]
    pub fn allowed_ports<I>(mut self, ports: I) -> Self
    where
        I: IntoIterator<Item = u16>,
    {
        let ports: Vec<u16> = ports.into_iter().collect();
        assert!(!ports.is_empty(), "allowed ports cannot be empty");
        self.config_mut().allowed_ports = ports;
        self
    }

    /// Adds a destination port to the standard `80`/`443` allowlist.
    #[must_use]
    pub fn allow_port(mut self, port: u16) -> Self {
        let config = self.config_mut();
        if !config.allowed_ports.contains(&port) {
            config.allowed_ports.push(port);
        }
        self
    }

    /// Sets the maximum number of redirects followed. `0` disables redirects.
    #[must_use]
    pub fn max_redirects(mut self, max: usize) -> Self {
        self.config_mut().max_redirects = max;
        self
    }

    /// Sets the maximum response body size in bytes.
    ///
    /// # Panics
    ///
    /// Panics if `bytes` is zero.
    #[must_use]
    pub fn max_response_bytes(mut self, bytes: usize) -> Self {
        assert!(bytes > 0, "max_response_bytes must be positive");
        self.config_mut().max_response_bytes = bytes;
        self
    }

    /// Sets the total timeout for each hop (connect + response body).
    ///
    /// # Panics
    ///
    /// Panics if `timeout` is zero.
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        assert!(!timeout.is_zero(), "timeout must be positive");
        self.config_mut().timeout = timeout;
        self
    }

    /// Sets the connect timeout for each hop.
    ///
    /// # Panics
    ///
    /// Panics if `timeout` is zero.
    #[must_use]
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        assert!(!timeout.is_zero(), "connect_timeout must be positive");
        self.config_mut().connect_timeout = timeout;
        self
    }

    /// Sends a `GET` request and follows validated redirects.
    pub async fn get(&self, url: &str) -> Result<SafeResponse, SafeHttpError> {
        self.send(Method::GET, url, None).await
    }

    /// Serializes `body` as JSON, sends a `POST` request, and follows validated
    /// redirects.
    pub async fn post_json<T: Serialize + ?Sized>(
        &self,
        url: &str,
        body: &T,
    ) -> Result<SafeResponse, SafeHttpError> {
        let bytes =
            serde_json::to_vec(body).map_err(|error| SafeHttpError::Body(error.to_string()))?;
        self.send(Method::POST, url, Some((bytes, "application/json")))
            .await
    }

    /// Sends an `application/x-www-form-urlencoded` `POST` request and follows
    /// validated redirects.
    ///
    /// Form fields are percent-encoded. This is intended for protocols such as
    /// OAuth 2.0 token requests; all URL, DNS, redirect, size, and time checks
    /// apply exactly as for [`SafeHttpClient::get`] and
    /// [`SafeHttpClient::post_json`].
    pub async fn post_form(
        &self,
        url: &str,
        form: &[(&str, &str)],
    ) -> Result<SafeResponse, SafeHttpError> {
        let mut serializer = form_urlencoded::Serializer::new(String::new());
        for (key, value) in form {
            serializer.append_pair(key, value);
        }
        let body = serializer.finish().into_bytes();
        self.send(
            Method::POST,
            url,
            Some((body, "application/x-www-form-urlencoded")),
        )
        .await
    }

    async fn send(
        &self,
        mut method: Method,
        url: &str,
        mut body: Option<(Vec<u8>, &'static str)>,
    ) -> Result<SafeResponse, SafeHttpError> {
        let mut current = self.parse_and_validate_url(url)?;
        let mut redirects = 0;

        loop {
            let (client, pinned_domain) = self.build_client(&current).await?;
            let mut request = client.request(method.clone(), current.clone());
            if let Some((bytes, content_type)) = &body {
                request = request
                    .header(header::CONTENT_TYPE, *content_type)
                    .body(bytes.clone());
            }

            let response = request
                .send()
                .await
                .map_err(|error| SafeHttpError::Http(error.to_string()))?;
            let status = response.status();
            let response_headers = response.headers().clone();

            if let Some(location) = redirect_location(status, &response_headers) {
                drop(pinned_domain);
                if redirects >= self.config.max_redirects {
                    return Err(SafeHttpError::RedirectLimitExceeded {
                        max: self.config.max_redirects,
                    });
                }
                let location = location
                    .to_str()
                    .map_err(|_| SafeHttpError::InvalidRedirect)?;
                let next = current
                    .join(location)
                    .map_err(|_| SafeHttpError::InvalidRedirect)?;
                // 303 always switches to GET. 301/302 on POST follow common
                // browser/proxy behavior and switch to GET; 307/308 preserve
                // method and body.
                if status == StatusCode::SEE_OTHER
                    || ((status == StatusCode::MOVED_PERMANENTLY || status == StatusCode::FOUND)
                        && method == Method::POST)
                {
                    method = Method::GET;
                    body = None;
                }
                current = self.parse_and_validate_url(next.as_str())?;
                redirects += 1;
                continue;
            }

            let mut bytes = Vec::new();
            let mut stream = response.bytes_stream();
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|error| SafeHttpError::Http(error.to_string()))?;
                if bytes.len().saturating_add(chunk.len()) > self.config.max_response_bytes {
                    return Err(SafeHttpError::ResponseTooLarge {
                        limit: self.config.max_response_bytes,
                    });
                }
                bytes.extend_from_slice(&chunk);
            }

            return Ok(SafeResponse {
                status,
                headers: response_headers,
                body: bytes,
            });
        }
    }

    fn parse_and_validate_url(&self, input: &str) -> Result<Url, SafeHttpError> {
        let mut url = Url::parse(input).map_err(|_| SafeHttpError::InvalidUrl)?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err(SafeHttpError::UserInfoNotAllowed);
        }
        url.set_fragment(None);

        match url.scheme() {
            "https" => {}
            "http" if self.config.allow_http => {}
            _ => return Err(SafeHttpError::SchemeNotAllowed),
        }

        let host = normalized_host(&url).ok_or(SafeHttpError::InvalidUrl)?;
        if !self.config.allowed_hosts.is_empty()
            && !self
                .config
                .allowed_hosts
                .iter()
                .any(|allowed| allowed == &host)
        {
            return Err(SafeHttpError::HostNotAllowed);
        }

        let port = url
            .port_or_known_default()
            .ok_or(SafeHttpError::InvalidUrl)?;
        if !self.config.allowed_ports.contains(&port) {
            return Err(SafeHttpError::PortNotAllowed(port));
        }

        Ok(url)
    }

    async fn build_client(
        &self,
        url: &Url,
    ) -> Result<(reqwest::Client, Option<String>), SafeHttpError> {
        let host = normalized_host(url).ok_or(SafeHttpError::InvalidUrl)?;
        let port = url
            .port_or_known_default()
            .ok_or(SafeHttpError::InvalidUrl)?;

        let pinned: Option<(String, SocketAddr)> = if let Ok(ip) = host.parse::<IpAddr>() {
            let canonical = ip.to_canonical();
            if !self.config.allow_private_networks && !is_public_ip(canonical) {
                return Err(SafeHttpError::BlockedAddress);
            }
            None
        } else {
            let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
                .await
                .map_err(|_| SafeHttpError::DnsResolutionFailed)?
                .collect();
            if addresses.is_empty() {
                return Err(SafeHttpError::DnsResolutionFailed);
            }
            let mut selected = None;
            for address in addresses {
                let ip = address.ip().to_canonical();
                if !self.config.allow_private_networks && !is_public_ip(ip) {
                    // Reject the whole hostname if any answer is non-public:
                    // a mixed answer is a rebinding attempt or misconfiguration.
                    return Err(SafeHttpError::BlockedAddress);
                }
                if selected.is_none() {
                    selected = Some(SocketAddr::new(ip, address.port()));
                }
            }
            let selected = selected.ok_or(SafeHttpError::DnsResolutionFailed)?;
            Some((host, selected))
        };

        let mut builder = reqwest::Client::builder()
            .redirect(Policy::none())
            .no_proxy()
            .https_only(!self.config.allow_http)
            .timeout(self.config.timeout)
            .connect_timeout(self.config.connect_timeout)
            .user_agent(USER_AGENT);

        let mut pinned_domain = None;
        if let Some((domain, address)) = pinned {
            builder = builder.resolve(&domain, address);
            pinned_domain = Some(domain);
        }

        let client = builder
            .build()
            .map_err(|error| SafeHttpError::Http(error.to_string()))?;
        Ok((client, pinned_domain))
    }
}

fn redirect_location(status: StatusCode, headers: &HeaderMap) -> Option<&http::HeaderValue> {
    if matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    ) {
        headers.get(header::LOCATION)
    } else {
        None
    }
}

fn normalized_host(url: &Url) -> Option<String> {
    let host = url
        .host_str()?
        .trim_start_matches('[')
        .trim_end_matches(']');
    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_private_special_and_metadata_addresses() {
        for blocked in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.1.1",
            "192.88.99.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "fc00::1",
            "fd00::1",
            "fe80::1",
            "ff02::1",
            "2001::1",
            "2001:db8::1",
            "2002:7f00:1::1",
            "64:ff9b::7f00:1",
            "100::1",
            "3fff::1",
        ] {
            let ip: IpAddr = blocked.parse().expect("test address parses");
            assert!(!is_public_ip(ip), "expected {blocked} to be blocked");
        }
    }

    #[test]
    fn allows_public_unicast_addresses() {
        for allowed in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "172.15.255.255",
            "172.32.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
        ] {
            let ip: IpAddr = allowed.parse().expect("test address parses");
            assert!(is_public_ip(ip), "expected {allowed} to be public");
        }
    }

    fn redirect_response(status: StatusCode, location: &str) -> axum::response::Response {
        use axum::response::IntoResponse;

        let mut response = status.into_response();
        response.headers_mut().insert(
            header::LOCATION,
            location.parse().expect("test location is a valid header"),
        );
        response
    }

    #[tokio::test]
    async fn follows_validated_redirects_and_rewrites_post_on_303() {
        use axum::Json;
        use axum::extract::State;
        use axum::routing::{get, post};
        use serde_json::{Value, json};

        async fn ok() -> &'static str {
            "hello"
        }
        async fn echo(Json(value): Json<Value>) -> Json<Value> {
            Json(value)
        }
        async fn large() -> String {
            "x".repeat(4096)
        }
        async fn redirect_ok() -> axum::response::Response {
            redirect_response(StatusCode::FOUND, "/ok")
        }
        async fn redirect_loop() -> axum::response::Response {
            redirect_response(StatusCode::FOUND, "/redirect-loop")
        }
        async fn redirect_303(State(_port): State<u16>) -> axum::response::Response {
            redirect_response(StatusCode::SEE_OTHER, "/ok")
        }
        async fn redirect_host(State(port): State<u16>) -> axum::response::Response {
            redirect_response(StatusCode::FOUND, &format!("http://localhost:{port}/ok"))
        }
        async fn redirect_port() -> axum::response::Response {
            redirect_response(StatusCode::FOUND, "https://127.0.0.1:1/ok")
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let addr = listener.local_addr().expect("listener address");
        let port = addr.port();
        let router = axum::Router::new()
            .route("/ok", get(ok))
            .route("/echo", post(echo))
            .route("/large", get(large))
            .route("/redirect", get(redirect_ok))
            .route("/redirect-303", post(redirect_303))
            .route("/redirect-loop", get(redirect_loop))
            .route("/redirect-host", get(redirect_host))
            .route("/redirect-port", get(redirect_port))
            .with_state(port);
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let base = format!("http://127.0.0.1:{port}");
        let client = SafeHttpClient::new()
            .allow_http(true)
            .allow_private_networks(true)
            .allow_port(port)
            .allowed_hosts(["127.0.0.1"])
            .timeout(Duration::from_secs(5));

        let response = client.get(&format!("{base}/ok")).await.expect("GET /ok");
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.text(), "hello");

        let response = client
            .post_json(&format!("{base}/echo"), &json!({ "answer": 42 }))
            .await
            .expect("POST /echo");
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&response.body).expect("echo JSON"),
            json!({ "answer": 42 })
        );

        let response = client
            .get(&format!("{base}/redirect"))
            .await
            .expect("GET redirect");
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.text(), "hello");

        // 303 See Other turns the POST into a GET; /ok only accepts GET.
        let response = client
            .post_json(&format!("{base}/redirect-303"), &json!({}))
            .await
            .expect("POST redirect-303");
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.text(), "hello");

        // Redirects are re-validated: localhost is not in allowed_hosts, even
        // though it resolves to the same private address that is allowed here.
        assert_eq!(
            client.get(&format!("{base}/redirect-host")).await,
            Err(SafeHttpError::HostNotAllowed)
        );
        // A redirect to a non-allowlisted port is rejected before connecting.
        assert_eq!(
            client.get(&format!("{base}/redirect-port")).await,
            Err(SafeHttpError::PortNotAllowed(1))
        );

        let limited_redirects = client.clone().max_redirects(2);
        assert_eq!(
            limited_redirects
                .get(&format!("{base}/redirect-loop"))
                .await,
            Err(SafeHttpError::RedirectLimitExceeded { max: 2 })
        );

        let limited_body = client.clone().max_response_bytes(100);
        assert_eq!(
            limited_body.get(&format!("{base}/large")).await,
            Err(SafeHttpError::ResponseTooLarge { limit: 100 })
        );

        // With private networks still blocked, the same local destination is
        // refused before a connection is made even with host/port/HTTP allowed.
        let no_private = SafeHttpClient::new()
            .allow_http(true)
            .allow_port(port)
            .allowed_hosts(["127.0.0.1"]);
        assert_eq!(
            no_private.get(&format!("{base}/ok")).await,
            Err(SafeHttpError::BlockedAddress)
        );

        server.abort();
    }

    #[tokio::test]
    async fn rejects_bad_urls_schemes_ports_hosts_and_local_targets_without_network() {
        let client = SafeHttpClient::new();

        assert_eq!(
            client.get("http://example.com/").await,
            Err(SafeHttpError::SchemeNotAllowed)
        );
        assert_eq!(
            client.get("ftp://example.com/").await,
            Err(SafeHttpError::SchemeNotAllowed)
        );
        assert_eq!(
            client.get("not a url").await,
            Err(SafeHttpError::InvalidUrl)
        );
        assert_eq!(
            client.get("https://user:pass@example.com/").await,
            Err(SafeHttpError::UserInfoNotAllowed)
        );
        assert_eq!(
            client.get("https://example.com:8443/").await,
            Err(SafeHttpError::PortNotAllowed(8443))
        );
        assert_eq!(
            client
                .clone()
                .allowed_hosts(["api.example.com"])
                .get("https://example.com/")
                .await,
            Err(SafeHttpError::HostNotAllowed)
        );
        assert_eq!(
            client.get("https://127.0.0.1/").await,
            Err(SafeHttpError::BlockedAddress)
        );
        assert_eq!(
            client
                .get("https://169.254.169.254/latest/meta-data/")
                .await,
            Err(SafeHttpError::BlockedAddress)
        );
        assert_eq!(
            client.get("https://[::ffff:127.0.0.1]/").await,
            Err(SafeHttpError::BlockedAddress)
        );
        assert_eq!(
            client.get("https://[::1]/").await,
            Err(SafeHttpError::BlockedAddress)
        );
        assert_eq!(
            client.get("https://localhost/").await,
            Err(SafeHttpError::BlockedAddress)
        );
        assert_eq!(
            client.get("https://example.com:0/").await,
            Err(SafeHttpError::PortNotAllowed(0))
        );
    }
}
