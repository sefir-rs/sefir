//! ETag generation and `If-Match` / `If-None-Match` precondition helpers.

use axum::extract::FromRequestParts;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::request::Parts;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use sefir_core::ApiError;
use sha2::{Digest, Sha256};

/// A strong or weak HTTP entity tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ETag {
    /// Whether the tag is weak (`W/"..."`).
    pub weak: bool,
    /// Opaque tag value including surrounding quotes, for example `"abc"`.
    pub tag: String,
}

impl ETag {
    /// Creates an ETag from already-quoted tag text (or adds quotes when
    /// missing).
    #[must_use]
    pub fn new(tag: impl Into<String>) -> Self {
        let tag = tag.into();
        let tag = if tag.starts_with('"') && tag.ends_with('"') {
            tag
        } else {
            format!("\"{}\"", tag.trim_matches('"'))
        };
        Self { weak: false, tag }
    }

    /// Creates a strong content-derived ETag from `bytes` using SHA-256.
    #[must_use]
    pub fn content(bytes: &[u8]) -> Self {
        Self::new(URL_SAFE_NO_PAD.encode(Sha256::digest(bytes)))
    }

    /// Returns a weak version of this tag.
    #[must_use]
    pub fn into_weak(mut self) -> Self {
        self.weak = true;
        self
    }

    /// Parses one entity-tag token such as `W/"abc"` or `"abc"`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        let (weak, tag) = match raw.strip_prefix("W/") {
            Some(rest) => (true, rest),
            None => (false, raw),
        };
        if tag.len() >= 2 && tag.starts_with('"') && tag.ends_with('"') {
            Some(Self {
                weak,
                tag: tag.to_owned(),
            })
        } else {
            None
        }
    }

    /// Formats the header value.
    #[must_use]
    pub fn to_header_value(&self) -> String {
        if self.weak {
            format!("W/{}", self.tag)
        } else {
            self.tag.clone()
        }
    }

    /// Strong comparison: both tags must be strong and identical.
    #[must_use]
    pub fn strongly_matches(&self, other: &Self) -> bool {
        !self.weak && !other.weak && self.tag == other.tag
    }

    /// Weak comparison: opaque tags are equal regardless of weakness.
    #[must_use]
    pub fn weakly_matches(&self, other: &Self) -> bool {
        self.tag == other.tag
    }
}

impl std::fmt::Display for ETag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_header_value())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TagList {
    Any,
    Tags(Vec<ETag>),
}

impl TagList {
    fn parse(value: &str) -> Option<Self> {
        let value = value.trim();
        if value == "*" {
            return Some(Self::Any);
        }
        let mut tags = Vec::new();
        for token in value.split(',') {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            let tag = ETag::parse(token)?;
            tags.push(tag);
        }
        if tags.is_empty() {
            None
        } else {
            Some(Self::Tags(tags))
        }
    }

    fn strong_match(&self, current: &ETag) -> bool {
        match self {
            Self::Any => true,
            Self::Tags(tags) => tags.iter().any(|tag| tag.strongly_matches(current)),
        }
    }

    fn weak_match(&self, current: &ETag) -> bool {
        match self {
            Self::Any => true,
            Self::Tags(tags) => tags.iter().any(|tag| tag.weakly_matches(current)),
        }
    }
}

/// Parsed `If-Match` and `If-None-Match` request headers.
///
/// Extract it in a handler with `preconditions: Preconditions`, then call
/// [`Preconditions::require_if_match`] for writes or
/// [`Preconditions::is_not_modified`] for conditional reads.
#[derive(Debug, Clone, Default)]
pub struct Preconditions {
    if_match: Option<TagList>,
    if_none_match: Option<TagList>,
}

impl Preconditions {
    /// Parses preconditions from headers. Present but malformed header values
    /// are treated as non-matching (and therefore fail preconditions closed).
    #[must_use]
    pub fn from_headers(headers: &HeaderMap) -> Self {
        let if_match = headers
            .get(header::IF_MATCH)
            .and_then(|value| value.to_str().ok())
            .and_then(TagList::parse)
            .or_else(|| {
                headers
                    .get(header::IF_MATCH)
                    .map(|_| TagList::Tags(Vec::new()))
            });
        let if_none_match = headers
            .get(header::IF_NONE_MATCH)
            .and_then(|value| value.to_str().ok())
            .and_then(TagList::parse)
            .or_else(|| {
                headers
                    .get(header::IF_NONE_MATCH)
                    .map(|_| TagList::Tags(Vec::new()))
            });
        Self {
            if_match,
            if_none_match,
        }
    }

    /// Requires a matching `If-Match` header for a mutation of a resource
    /// currently at `current`.
    ///
    /// Returns `428 precondition_required` when `If-Match` is missing and
    /// `412 precondition_failed` when it does not strongly match `current`.
    ///
    /// # Errors
    ///
    /// Returns the Problem Details error described above.
    pub fn require_if_match(&self, current: &ETag) -> Result<(), ApiError> {
        let Some(if_match) = &self.if_match else {
            return Err(ApiError::new(
                StatusCode::PRECONDITION_REQUIRED,
                "precondition_required",
                "This request requires an If-Match header with the current ETag.",
            ));
        };
        if if_match.strong_match(current) {
            Ok(())
        } else {
            Err(precondition_failed())
        }
    }

    /// Returns `true` when a conditional `GET`/`HEAD` may return
    /// `304 Not Modified` because `If-None-Match` weakly matches `current`.
    #[must_use]
    pub fn is_not_modified(&self, current: &ETag) -> bool {
        self.if_none_match
            .as_ref()
            .is_some_and(|list| list.weak_match(current))
    }
}

impl<S> FromRequestParts<S> for Preconditions
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self::from_headers(&parts.headers))
    }
}

fn precondition_failed() -> ApiError {
    ApiError::new(
        StatusCode::PRECONDITION_FAILED,
        "precondition_failed",
        "The resource has changed since it was last read.",
    )
}

/// Adds an `ETag` header to a response.
#[must_use]
pub fn with_etag(mut response: Response, etag: &ETag) -> Response {
    if let Ok(value) = HeaderValue::from_str(&etag.to_header_value()) {
        response.headers_mut().insert(header::ETAG, value);
    }
    response
}

/// Builds a `304 Not Modified` response carrying `etag`.
#[must_use]
pub fn not_modified(etag: &ETag) -> Response {
    let mut response = StatusCode::NOT_MODIFIED.into_response();
    if let Ok(value) = HeaderValue::from_str(&etag.to_header_value()) {
        response.headers_mut().insert(header::ETAG, value);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn etags_parse_and_compare_strongly_and_weakly() {
        let strong = ETag::new("abc");
        let weak = strong.clone().into_weak();
        assert_eq!(strong.to_header_value(), "\"abc\"");
        assert_eq!(weak.to_header_value(), "W/\"abc\"");
        assert!(strong.strongly_matches(&ETag::parse("\"abc\"").expect("parse")));
        assert!(!weak.strongly_matches(&strong));
        assert!(weak.weakly_matches(&strong));
        assert_eq!(ETag::content(b"hello"), ETag::content(b"hello"));
        assert_ne!(ETag::content(b"hello"), ETag::content(b"world"));
    }

    #[test]
    fn preconditions_enforce_if_match_and_if_none_match() {
        let current = ETag::new("v1");
        let missing = Preconditions::default();
        assert_eq!(
            missing.require_if_match(&current).unwrap_err().code(),
            "precondition_required"
        );

        let mut headers = HeaderMap::new();
        headers.insert(header::IF_MATCH, HeaderValue::from_static("\"v0\", \"v1\""));
        let ok = Preconditions::from_headers(&headers);
        assert!(ok.require_if_match(&current).is_ok());

        headers.insert(header::IF_MATCH, HeaderValue::from_static("W/\"v1\""));
        let weak = Preconditions::from_headers(&headers);
        assert_eq!(
            weak.require_if_match(&current).unwrap_err().code(),
            "precondition_failed"
        );

        headers.insert(header::IF_MATCH, HeaderValue::from_static("*"));
        assert!(
            Preconditions::from_headers(&headers)
                .require_if_match(&current)
                .is_ok()
        );

        headers.remove(header::IF_MATCH);
        headers.insert(header::IF_NONE_MATCH, HeaderValue::from_static("W/\"v1\""));
        assert!(Preconditions::from_headers(&headers).is_not_modified(&current));
    }
}
