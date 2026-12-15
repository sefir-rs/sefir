//! RFC 9457 Problem Details errors.

use axum::body::Body;
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode, header};
use serde::{Deserialize, Serialize};

use crate::validate::{FieldError, ValidationErrors};

/// Base URI used for `type` members of generated Problem Details documents.
///
/// The URI is a stable identifier, not a guarantee that a human-readable page
/// exists at that address.
pub const PROBLEM_TYPE_BASE: &str = "https://sefir.rs/problems/";

/// Returns the problem type URI for a machine-readable error code.
#[must_use]
pub fn problem_type_uri(code: &str) -> String {
    format!("{PROBLEM_TYPE_BASE}{code}")
}

/// RFC 9457 Problem Details document returned for every [`ApiError`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProblemDetails {
    /// URI identifying the problem type.
    #[serde(rename = "type")]
    pub type_uri: String,
    /// Short, human-readable summary of the problem type.
    pub title: String,
    /// HTTP status code.
    pub status: u16,
    /// Human-readable explanation specific to this occurrence.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Stable machine-readable error code.
    pub code: String,
    /// Field-level validation failures, when applicable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<FieldError>,
    /// Request correlation identifier, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

/// An error that can be returned from a Sefir handler.
///
/// `ApiError` serializes as RFC 9457 Problem Details with the
/// `application/problem+json` content type. Use the constructor matching the
/// HTTP status you need, or [`ApiError::new`] with a custom machine-readable
/// code.
#[derive(Debug, Clone)]
pub struct ApiError {
    status: StatusCode,
    code: String,
    title: Option<String>,
    detail: Option<String>,
    errors: Vec<FieldError>,
}

/// Convenience alias for handler results.
pub type ApiResult<T> = Result<T, ApiError>;

impl ApiError {
    /// Creates an error with an explicit HTTP status and machine-readable code.
    ///
    /// `detail` is returned to the client. Do not put secrets, SQL, or internal
    /// paths in it; use [`ApiError::internal_from`] for unexpected failures.
    #[must_use]
    pub fn new(status: StatusCode, code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            title: None,
            detail: Some(detail.into()),
            errors: Vec::new(),
        }
    }

    /// Overrides the default title derived from the HTTP status reason phrase.
    #[must_use]
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// Creates a `400 Bad Request` error.
    #[must_use]
    pub fn bad_request(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "bad_request", detail)
    }

    /// Creates a `401 Unauthorized` error.
    #[must_use]
    pub fn unauthorized(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized", detail)
    }

    /// Creates a `403 Forbidden` error.
    #[must_use]
    pub fn forbidden(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", detail)
    }

    /// Creates a `404 Not Found` error.
    #[must_use]
    pub fn not_found(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", detail)
    }

    /// Creates a `405 Method Not Allowed` error.
    #[must_use]
    pub fn method_not_allowed(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed", detail)
    }

    /// Creates a `409 Conflict` error.
    #[must_use]
    pub fn conflict(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "conflict", detail)
    }

    /// Creates a `413 Payload Too Large` error.
    #[must_use]
    pub fn payload_too_large(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large", detail)
    }

    /// Creates a `415 Unsupported Media Type` error.
    #[must_use]
    pub fn unsupported_media_type(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            detail,
        )
    }

    /// Creates a `422 Unprocessable Content` error without field details.
    #[must_use]
    pub fn unprocessable_entity(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unprocessable_entity",
            detail,
        )
    }

    /// Creates a `422` validation error from field-level failures.
    #[must_use]
    pub fn validation(errors: ValidationErrors) -> Self {
        Self {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            code: "validation_error".to_owned(),
            title: Some("Validation failed".to_owned()),
            detail: Some("One or more fields failed validation.".to_owned()),
            errors: errors.errors,
        }
    }

    /// Creates a `500 Internal Server Error` with a client-safe detail.
    ///
    /// The detail is sent to the client. Prefer [`ApiError::internal_from`],
    /// which logs the real error and returns a generic message.
    #[must_use]
    pub fn internal(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", detail)
    }

    /// Logs the underlying error and returns a generic `500` response.
    ///
    /// The returned payload never contains the source error's text, so database
    /// errors, file paths, and similar details do not leak to clients.
    #[must_use]
    pub fn internal_from(error: impl std::fmt::Display) -> Self {
        tracing::error!(error = %error, "internal server error");
        Self::internal("An unexpected error occurred.")
    }

    /// Returns the HTTP status.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// Returns the machine-readable error code.
    #[must_use]
    pub fn code(&self) -> &str {
        &self.code
    }

    /// Converts the error into its Problem Details representation.
    #[must_use]
    pub fn problem(&self) -> ProblemDetails {
        let title = self
            .title
            .clone()
            .unwrap_or_else(|| self.status.canonical_reason().unwrap_or("Error").to_owned());
        ProblemDetails {
            type_uri: problem_type_uri(&self.code),
            title,
            status: self.status.as_u16(),
            detail: self.detail.clone(),
            code: self.code.clone(),
            errors: self.errors.clone(),
            request_id: None,
        }
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.status.as_u16(), self.code)?;
        if let Some(detail) = &self.detail {
            write!(f, ": {detail}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ApiError {}

impl From<ValidationErrors> for ApiError {
    fn from(errors: ValidationErrors) -> Self {
        Self::validation(errors)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = self.status;
        let problem = self.problem();
        let body = serde_json::to_vec(&problem).unwrap_or_else(|_| {
            br#"{"type":"https://sefir.rs/problems/internal_error","title":"Internal Server Error","status":500,"code":"internal_error"}"#.to_vec()
        });
        let mut response = Response::new(Body::from(body));
        *response.status_mut() = status;
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn problems_use_problem_json_and_expected_shape() {
        let error = ApiError::not_found("Todo not found");
        let response = error.clone().into_response();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/problem+json"
        );
        let problem = error.problem();
        assert_eq!(problem.type_uri, "https://sefir.rs/problems/not_found");
        assert_eq!(problem.title, "Not Found");
        assert_eq!(problem.status, 404);
        assert_eq!(problem.code, "not_found");
        assert_eq!(problem.detail.as_deref(), Some("Todo not found"));
        assert!(problem.errors.is_empty());
    }

    #[test]
    fn validation_errors_are_attached_to_problem() {
        let mut errors = ValidationErrors::new();
        errors.push("email", "email", "must be a valid email address");
        let error = ApiError::validation(errors);
        let problem = error.problem();
        assert_eq!(problem.status, 422);
        assert_eq!(problem.code, "validation_error");
        assert_eq!(problem.title, "Validation failed");
        assert_eq!(problem.errors.len(), 1);
        assert_eq!(problem.errors[0].field, "email");
    }
}
