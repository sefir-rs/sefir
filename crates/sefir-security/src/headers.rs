//! Response security headers.

use std::time::Duration;

use axum::http::{HeaderMap, HeaderName, HeaderValue};
use axum::response::Response;

/// HTTP Strict Transport Security settings.
///
/// HSTS is sent only for requests the middleware considers HTTPS (see
/// [`crate::Security::assume_https`]); sending it over plain HTTP has no effect
/// and hides misconfiguration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hsts {
    /// `max-age` in seconds. `0` disables HSTS in compliant browsers.
    pub max_age_secs: u64,
    /// Adds `includeSubDomains`.
    pub include_subdomains: bool,
    /// Adds the `preload` directive. Only use when every subdomain is ready
    /// for HSTS and the domain has been submitted to the preload list.
    pub preload: bool,
}

impl Hsts {
    /// Creates an HSTS policy with the given maximum age.
    #[must_use]
    pub fn new(max_age: Duration) -> Self {
        Self {
            max_age_secs: max_age.as_secs(),
            include_subdomains: false,
            preload: false,
        }
    }

    /// Includes all subdomains in the policy.
    #[must_use]
    pub fn include_subdomains(mut self, include: bool) -> Self {
        self.include_subdomains = include;
        self
    }

    /// Adds the `preload` directive.
    #[must_use]
    pub fn preload(mut self, preload: bool) -> Self {
        self.preload = preload;
        self
    }

    fn header_value(&self) -> Option<HeaderValue> {
        let mut value = format!("max-age={}", self.max_age_secs);
        if self.include_subdomains {
            value.push_str("; includeSubDomains");
        }
        if self.preload {
            value.push_str("; preload");
        }
        HeaderValue::from_str(&value).ok()
    }
}

/// Security headers applied to every response that passes through the security
/// middleware, including framework-generated errors.
///
/// Set a field to `None` to omit that header. Values must be valid HTTP header
/// values; an invalid value is logged and skipped rather than failing the
/// response or panicking.
///
/// `content_security_policy` is only inserted when the response does not
/// already carry one, so docs or a specific handler can provide a tailored
/// policy. The other headers overwrite response values to keep defaults
/// consistent.
#[derive(Debug, Clone)]
pub struct HeaderPolicy {
    /// Defaults to `frame-ancestors 'none'`, which prevents framing without
    /// breaking API clients or the Scalar docs page. Set a stricter policy for
    /// pure JSON APIs, for example `default-src 'none'; frame-ancestors 'none'`.
    pub content_security_policy: Option<String>,
    /// Defaults to `DENY`.
    pub x_frame_options: Option<String>,
    /// Defaults to `nosniff`.
    pub x_content_type_options: Option<String>,
    /// Defaults to `no-referrer`.
    pub referrer_policy: Option<String>,
    /// Defaults to disabling camera, geolocation, microphone, payment and USB.
    pub permissions_policy: Option<String>,
    /// Defaults to `same-origin`.
    pub cross_origin_opener_policy: Option<String>,
    /// Defaults to `same-origin`.
    pub cross_origin_resource_policy: Option<String>,
    /// HSTS policy. Disabled by default; enable it only when HTTPS is
    /// guaranteed for the deployment.
    pub hsts: Option<Hsts>,
}

impl Default for HeaderPolicy {
    fn default() -> Self {
        Self {
            content_security_policy: Some("frame-ancestors 'none'".to_owned()),
            x_frame_options: Some("DENY".to_owned()),
            x_content_type_options: Some("nosniff".to_owned()),
            referrer_policy: Some("no-referrer".to_owned()),
            permissions_policy: Some(
                "camera=(), geolocation=(), microphone=(), payment=(), usb=()".to_owned(),
            ),
            cross_origin_opener_policy: Some("same-origin".to_owned()),
            cross_origin_resource_policy: Some("same-origin".to_owned()),
            hsts: None,
        }
    }
}

pub(crate) fn apply_headers(policy: &HeaderPolicy, response: &mut Response, is_https: bool) {
    let headers = response.headers_mut();

    if let Some(value) = &policy.content_security_policy
        && !headers.contains_key(name("content-security-policy"))
    {
        set(headers, "content-security-policy", value);
    }
    set_optional(headers, "x-frame-options", &policy.x_frame_options);
    set_optional(
        headers,
        "x-content-type-options",
        &policy.x_content_type_options,
    );
    set_optional(headers, "referrer-policy", &policy.referrer_policy);
    set_optional(headers, "permissions-policy", &policy.permissions_policy);
    set_optional(
        headers,
        "cross-origin-opener-policy",
        &policy.cross_origin_opener_policy,
    );
    set_optional(
        headers,
        "cross-origin-resource-policy",
        &policy.cross_origin_resource_policy,
    );

    if is_https
        && let Some(hsts) = &policy.hsts
        && let Some(value) = hsts.header_value()
    {
        headers.insert(name("strict-transport-security"), value);
    }
}

fn name(value: &'static str) -> HeaderName {
    HeaderName::from_static(value)
}

fn set_optional(headers: &mut HeaderMap, header_name: &'static str, value: &Option<String>) {
    if let Some(value) = value {
        set(headers, header_name, value);
    }
}

fn set(headers: &mut HeaderMap, header_name: &'static str, value: &str) {
    match HeaderValue::from_str(value) {
        Ok(parsed) => {
            headers.insert(name(header_name), parsed);
        }
        Err(_) => {
            tracing::error!(
                header = header_name,
                "invalid security header value configured; header skipped"
            );
        }
    }
}
