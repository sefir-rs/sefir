//! Explicit-allowlist Cross-Origin Resource Sharing (CORS) policy.

use std::time::Duration;

use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use sefir_core::ApiError;

const DEFAULT_MAX_AGE_SECS: u64 = 600;

/// Cross-origin resource sharing policy.
///
/// CORS is deny-by-default: no origin is allowed until it is added with
/// [`Cors::allow_origin`], or [`Cors::allow_any_origin`] is called. The
/// wildcard cannot be combined with credentials; attempting either order
/// panics at startup so a dangerous configuration cannot silently ship.
///
/// Preflight requests (`OPTIONS` with `Access-Control-Request-Method`) are
/// answered by the security middleware with `204` and the appropriate CORS
/// headers, without reaching a handler. Rejected preflights return `403`
/// Problem Details with codes `cors_origin_denied`, `cors_method_denied`, or
/// `cors_headers_denied`.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
/// use sefir_security::Cors;
///
/// let cors = Cors::new()
///     .allow_origin("https://app.example.com")
///     .allow_methods(["GET", "POST"])
///     .allow_headers(["authorization", "content-type"])
///     .allow_credentials(true)
///     .expose_headers(["x-request-id"])
///     .max_age(Duration::from_secs(600));
/// ```
#[derive(Debug, Clone)]
pub struct Cors {
    allow_any_origin: bool,
    allowed_origins: Vec<String>,
    allowed_methods: Vec<String>,
    allowed_headers: Vec<String>,
    exposed_headers: Vec<String>,
    allow_credentials: bool,
    max_age_secs: Option<u64>,
}

impl Default for Cors {
    fn default() -> Self {
        Self {
            allow_any_origin: false,
            allowed_origins: Vec::new(),
            allowed_methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            allowed_headers: ["accept", "content-type"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            exposed_headers: Vec::new(),
            allow_credentials: false,
            max_age_secs: Some(DEFAULT_MAX_AGE_SECS),
        }
    }
}

impl Cors {
    /// Creates a policy that allows no origins yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Allows one exact origin, for example `https://app.example.com` or
    /// `http://localhost:5173`.
    ///
    /// A trailing slash is removed and the value is ASCII-lowercased. The
    /// value must be a valid HTTP header value without whitespace.
    ///
    /// # Panics
    ///
    /// Panics if `origin` is empty, contains whitespace or control characters,
    /// or is not a valid header value.
    #[must_use]
    pub fn allow_origin(mut self, origin: impl AsRef<str>) -> Self {
        let origin = normalize_origin(origin.as_ref());
        self.allowed_origins.push(origin);
        self
    }

    /// Allows every origin using the `*` wildcard.
    ///
    /// Credentials are forbidden with a wildcard; calling
    /// [`Cors::allow_credentials`] with `true` after this method, or calling
    /// this method after enabling credentials, panics at startup.
    #[must_use]
    pub fn allow_any_origin(mut self) -> Self {
        assert!(
            !self.allow_credentials,
            "CORS wildcard origin cannot be combined with credentials"
        );
        self.allow_any_origin = true;
        self
    }

    /// Replaces the allowed methods list. Methods are normalized to uppercase.
    ///
    /// # Panics
    ///
    /// Panics if any method is not a valid HTTP method token or the list is
    /// empty.
    #[must_use]
    pub fn allow_methods<I, S>(mut self, methods: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut allowed = Vec::new();
        for method in methods {
            let value = method.as_ref().trim();
            let parsed = Method::from_bytes(value.as_bytes())
                .unwrap_or_else(|_| panic!("`{value}` is not a valid HTTP method"));
            allowed.push(parsed.as_str().to_owned());
        }
        assert!(!allowed.is_empty(), "CORS allowed methods cannot be empty");
        self.allowed_methods = allowed;
        self
    }

    /// Replaces the allowed request headers. Names are normalized to lowercase.
    ///
    /// `*` is not accepted: list every non-safelisted header explicitly, such
    /// as `authorization` or `x-api-key`.
    ///
    /// # Panics
    ///
    /// Panics if a name is not a valid HTTP header name, is `*`, or the list is
    /// empty.
    #[must_use]
    pub fn allow_headers<I, S>(mut self, headers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut allowed = Vec::new();
        for value in headers {
            let value = value.as_ref().trim();
            assert!(
                value != "*",
                "CORS wildcard request headers are not supported; list headers explicitly"
            );
            let parsed = HeaderName::from_bytes(value.as_bytes())
                .unwrap_or_else(|_| panic!("`{value}` is not a valid HTTP header name"));
            allowed.push(parsed.as_str().to_owned());
        }
        assert!(!allowed.is_empty(), "CORS allowed headers cannot be empty");
        self.allowed_headers = allowed;
        self
    }

    /// Adds response headers that browser scripts may read.
    ///
    /// # Panics
    ///
    /// Panics if a name is not a valid HTTP header name.
    #[must_use]
    pub fn expose_headers<I, S>(mut self, headers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for value in headers {
            let value = value.as_ref().trim();
            let parsed = HeaderName::from_bytes(value.as_bytes())
                .unwrap_or_else(|_| panic!("`{value}` is not a valid HTTP header name"));
            self.exposed_headers.push(parsed.as_str().to_owned());
        }
        self
    }

    /// Allows cookies and HTTP authentication credentials in cross-origin
    /// requests.
    ///
    /// # Panics
    ///
    /// Panics if [`Cors::allow_any_origin`] was previously called.
    #[must_use]
    pub fn allow_credentials(mut self, allow: bool) -> Self {
        assert!(
            !(allow && self.allow_any_origin),
            "CORS credentials cannot be combined with a wildcard origin"
        );
        self.allow_credentials = allow;
        self
    }

    /// Sets the preflight cache duration (`Access-Control-Max-Age`).
    #[must_use]
    pub fn max_age(mut self, max_age: Duration) -> Self {
        self.max_age_secs = Some(max_age.as_secs());
        self
    }

    /// Omits `Access-Control-Max-Age` from preflight responses.
    #[must_use]
    pub fn disable_max_age(mut self) -> Self {
        self.max_age_secs = None;
        self
    }

    fn origin_allowed(&self, origin: &str) -> bool {
        if self.allow_any_origin {
            return HeaderValue::from_str(origin).is_ok();
        }
        HeaderValue::from_str(origin).is_ok()
            && self
                .allowed_origins
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(origin))
    }

    /// Applies headers for an actual (non-preflight) cross-origin request.
    pub(crate) fn apply_actual(&self, headers: &mut HeaderMap, origin: &str) {
        append_vary(headers, "Origin");
        if !self.origin_allowed(origin) {
            return;
        }
        set_allow_origin(headers, self.allow_any_origin, origin);
        if self.allow_credentials {
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
                HeaderValue::from_static("true"),
            );
        }
        if !self.exposed_headers.is_empty()
            && let Ok(value) = HeaderValue::from_str(&self.exposed_headers.join(", "))
        {
            headers.insert(header::ACCESS_CONTROL_EXPOSE_HEADERS, value);
        }
    }

    /// Answers a CORS preflight request or returns a `403` Problem Details
    /// response when the origin, method, or requested headers are not allowed.
    pub(crate) fn preflight(&self, origin: &str, request_headers: &HeaderMap) -> Response {
        let mut response_headers = HeaderMap::new();
        append_vary(&mut response_headers, "Origin");
        append_vary(&mut response_headers, "Access-Control-Request-Method");
        append_vary(&mut response_headers, "Access-Control-Request-Headers");

        if !self.origin_allowed(origin) {
            return cors_problem(
                "cors_origin_denied",
                "The request origin is not allowed.",
                response_headers,
            );
        }

        let requested_method = request_headers
            .get(header::ACCESS_CONTROL_REQUEST_METHOD)
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .and_then(|value| Method::from_bytes(value.as_bytes()).ok());
        let Some(requested_method) = requested_method else {
            return cors_problem(
                "cors_method_denied",
                "The requested CORS method is missing or invalid.",
                response_headers,
            );
        };
        let method = requested_method.as_str();
        if !self.allowed_methods.iter().any(|allowed| allowed == method) {
            return cors_problem(
                "cors_method_denied",
                "The requested CORS method is not allowed.",
                response_headers,
            );
        }

        let mut requested_headers = Vec::new();
        for value in request_headers.get_all(header::ACCESS_CONTROL_REQUEST_HEADERS) {
            let Ok(value) = value.to_str() else {
                return cors_problem(
                    "cors_headers_denied",
                    "The requested CORS headers are invalid.",
                    response_headers,
                );
            };
            for header in value.split(',').map(str::trim).filter(|h| !h.is_empty()) {
                let Ok(parsed) = HeaderName::from_bytes(header.as_bytes()) else {
                    return cors_problem(
                        "cors_headers_denied",
                        "The requested CORS headers are invalid.",
                        response_headers,
                    );
                };
                let name = parsed.as_str().to_owned();
                if !self.allowed_headers.iter().any(|allowed| allowed == &name) {
                    return cors_problem(
                        "cors_headers_denied",
                        "A requested CORS header is not allowed.",
                        response_headers,
                    );
                }
                if !requested_headers.contains(&name) {
                    requested_headers.push(name);
                }
            }
        }

        let mut response = StatusCode::NO_CONTENT.into_response();
        let headers = response.headers_mut();
        for (name, value) in response_headers {
            if let Some(name) = name {
                headers.append(name, value);
            }
        }
        set_allow_origin(headers, self.allow_any_origin, origin);
        if self.allow_credentials {
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
                HeaderValue::from_static("true"),
            );
        }
        if let Ok(value) = HeaderValue::from_str(&self.allowed_methods.join(", ")) {
            headers.insert(header::ACCESS_CONTROL_ALLOW_METHODS, value);
        }
        if !requested_headers.is_empty()
            && let Ok(value) = HeaderValue::from_str(&requested_headers.join(", "))
        {
            headers.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, value);
        }
        if let Some(max_age) = self.max_age_secs
            && let Ok(value) = HeaderValue::from_str(&max_age.to_string())
        {
            headers.insert(header::ACCESS_CONTROL_MAX_AGE, value);
        }
        response
    }
}

fn normalize_origin(origin: &str) -> String {
    let origin = origin.trim().trim_end_matches('/');
    assert!(!origin.is_empty(), "CORS origin must not be empty");
    assert!(
        !origin
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control()),
        "CORS origin must not contain whitespace or control characters"
    );
    assert!(
        HeaderValue::from_str(origin).is_ok(),
        "CORS origin must be a valid HTTP header value"
    );
    origin.to_ascii_lowercase()
}

fn set_allow_origin(headers: &mut HeaderMap, wildcard: bool, origin: &str) {
    if wildcard {
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        );
    } else if let Ok(value) = HeaderValue::from_str(origin) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, value);
    }
}

fn append_vary(headers: &mut HeaderMap, value: &'static str) {
    headers.append(header::VARY, HeaderValue::from_static(value));
}

fn cors_problem(code: &'static str, detail: &'static str, vary: HeaderMap) -> Response {
    let mut response = ApiError::new(StatusCode::FORBIDDEN, code, detail).into_response();
    for (name, value) in vary {
        if let Some(name) = name {
            response.headers_mut().append(name, value);
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_and_credentials_cannot_be_combined() {
        let wildcard_then_credentials =
            std::panic::catch_unwind(|| Cors::new().allow_any_origin().allow_credentials(true));
        assert!(wildcard_then_credentials.is_err());

        let credentials_then_wildcard =
            std::panic::catch_unwind(|| Cors::new().allow_credentials(true).allow_any_origin());
        assert!(credentials_then_wildcard.is_err());
    }

    #[test]
    fn origins_are_normalized() {
        let cors = Cors::new().allow_origin(" https://App.Example.com/ ");
        let mut headers = HeaderMap::new();
        cors.apply_actual(&mut headers, "https://app.example.com");
        assert_eq!(
            headers[header::ACCESS_CONTROL_ALLOW_ORIGIN],
            "https://app.example.com"
        );
    }

    #[test]
    fn wildcard_headers_are_rejected() {
        let result = std::panic::catch_unwind(|| Cors::new().allow_headers(["*"]));
        assert!(result.is_err());
    }
}
