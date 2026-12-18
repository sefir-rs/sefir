//! Bounded multipart/form-data extraction with Problem Details rejections.
//!
//! [`Multipart`] parses an entire `multipart/form-data` request into in-memory
//! fields while enforcing per-part and aggregate limits from
//! [`MultipartLimits`]. Register custom limits with
//! `App::state(MultipartLimits { ... })`; otherwise the defaults apply.
//! The security body-limit layer still caps the raw request body, and a route
//! can raise or lower it with `body_limit = <bytes>`.

use std::fmt;

use axum::body::Bytes;
use axum::extract::multipart::{MultipartError, MultipartRejection};
use axum::extract::{FromRequest, Multipart as AxumMultipart, Request};
use http::{StatusCode, header};

use crate::error::ApiError;
use crate::state::SefirState;

const DEFAULT_MAX_FIELDS: usize = 32;
const DEFAULT_MAX_FIELD_NAME_BYTES: usize = 128;
const DEFAULT_MAX_FILE_NAME_BYTES: usize = 255;
const DEFAULT_MAX_TEXT_FIELD_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_FILE_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;

/// Limits enforced by the [`Multipart`] extractor.
///
/// Fields without a filename are treated as text fields and use
/// `max_text_field_bytes`; fields with a filename use `max_file_bytes`.
/// `max_total_bytes` bounds the sum of decoded part sizes. Register a custom
/// value with `App::state(MultipartLimits { ... })`; the extractor falls back
/// to [`MultipartLimits::default`] when none is registered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultipartLimits {
    /// Maximum number of parts (text and file fields combined).
    pub max_fields: usize,
    /// Maximum bytes in a part `name`.
    pub max_field_name_bytes: usize,
    /// Maximum bytes in a file part's `filename`.
    pub max_file_name_bytes: usize,
    /// Maximum bytes in one text field (no filename).
    pub max_text_field_bytes: usize,
    /// Maximum bytes in one file field (has a filename).
    pub max_file_bytes: usize,
    /// Maximum bytes across all decoded parts.
    pub max_total_bytes: usize,
}

impl Default for MultipartLimits {
    fn default() -> Self {
        Self {
            max_fields: DEFAULT_MAX_FIELDS,
            max_field_name_bytes: DEFAULT_MAX_FIELD_NAME_BYTES,
            max_file_name_bytes: DEFAULT_MAX_FILE_NAME_BYTES,
            max_text_field_bytes: DEFAULT_MAX_TEXT_FIELD_BYTES,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
        }
    }
}

impl MultipartLimits {
    /// Creates the default limits.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// One parsed multipart field.
///
/// `Debug` intentionally shows only metadata (name, filename, content type,
/// size) and never the field bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct MultipartField {
    name: String,
    file_name: Option<String>,
    content_type: Option<String>,
    bytes: Bytes,
}

impl fmt::Debug for MultipartField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MultipartField")
            .field("name", &self.name)
            .field("file_name", &self.file_name)
            .field("content_type", &self.content_type)
            .field("size", &self.bytes.len())
            .finish()
    }
}

impl MultipartField {
    /// Form field name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Client-supplied filename for file fields; `None` for text fields.
    #[must_use]
    pub fn file_name(&self) -> Option<&str> {
        self.file_name.as_deref()
    }

    /// Part `Content-Type`, when supplied by the client.
    #[must_use]
    pub fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }

    /// Raw field bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Number of decoded bytes in this field.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` when the field is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Returns `true` when a filename was supplied.
    #[must_use]
    pub fn is_file(&self) -> bool {
        self.file_name.is_some()
    }

    /// Decodes the field as UTF-8 text.
    ///
    /// # Errors
    ///
    /// Returns `422` Problem Details with code `invalid_field_encoding` when
    /// the bytes are not valid UTF-8.
    pub fn text(&self) -> Result<&str, ApiError> {
        std::str::from_utf8(&self.bytes).map_err(|_| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_field_encoding",
                format!("Multipart field `{}` is not valid UTF-8 text.", self.name),
            )
        })
    }
}

/// Parsed `multipart/form-data` request body.
///
/// Use `Multipart` as the final handler argument. Malformed forms return `400
/// invalid_multipart`, a non-multipart Content-Type returns `415
/// unsupported_media_type`, and limit violations return `413
/// payload_too_large` Problem Details. `Debug` shows field metadata only.
#[derive(Clone, PartialEq, Eq)]
pub struct Multipart(
    /// Parsed fields in request order.
    pub Vec<MultipartField>,
);

impl fmt::Debug for Multipart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Multipart").field(&self.0).finish()
    }
}

impl Multipart {
    /// Returns all fields in request order.
    #[must_use]
    pub fn fields(&self) -> &[MultipartField] {
        &self.0
    }

    /// Number of parsed fields.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` when the form had no fields.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns the first field with `name` (text or file).
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&MultipartField> {
        self.0.iter().find(|field| field.name == name)
    }

    /// Iterates over every field named `name`.
    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a MultipartField> + 'a {
        self.0.iter().filter(move |field| field.name == name)
    }

    /// Returns the first file field named `name`.
    #[must_use]
    pub fn file(&self, name: &str) -> Option<&MultipartField> {
        self.0
            .iter()
            .find(|field| field.name == name && field.is_file())
    }

    /// Returns the first text field named `name` if it is present and valid
    /// UTF-8. Use [`Multipart::get`] and [`MultipartField::text`] when a
    /// malformed encoding should produce an error instead of `None`.
    #[must_use]
    pub fn text(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|field| field.name == name && !field.is_file())
            .and_then(|field| std::str::from_utf8(&field.bytes).ok())
    }
}

impl FromRequest<SefirState> for Multipart {
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &SefirState) -> Result<Self, Self::Rejection> {
        // Validate the media type ourselves so missing/non-multipart requests
        // always map to 415 and a multipart header without a boundary maps to
        // 400 with an actionable message.
        let content_type = request
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok());
        let Some(content_type) = content_type else {
            return Err(unsupported_multipart(
                "Expected a multipart/form-data Content-Type with a boundary.",
            ));
        };
        let mut segments = content_type.split(';');
        let media_type = segments.next().unwrap_or_default().trim();
        if !media_type.eq_ignore_ascii_case("multipart/form-data") {
            return Err(unsupported_multipart(
                "Expected a multipart/form-data request body.",
            ));
        }
        let has_boundary = segments.any(|parameter| {
            let parameter = parameter.trim();
            parameter
                .get(..9)
                .is_some_and(|name| name.eq_ignore_ascii_case("boundary="))
                && !parameter[9..].trim().trim_matches('"').is_empty()
        });
        if !has_boundary {
            return Err(invalid_multipart(
                "The multipart/form-data Content-Type must include a boundary parameter.",
            ));
        }

        let limits = state.get::<MultipartLimits>().unwrap_or_default();
        let mut form = AxumMultipart::from_request(request, state)
            .await
            .map_err(map_axum_rejection)?;

        let mut fields: Vec<MultipartField> = Vec::new();
        let mut total_bytes: usize = 0;

        loop {
            let next = form.next_field().await.map_err(map_stream_error)?;
            let Some(mut field) = next else {
                break;
            };

            if fields.len() >= limits.max_fields {
                return Err(too_large(format!(
                    "Multipart form has more than {} fields.",
                    limits.max_fields
                )));
            }

            let name = field
                .name()
                .ok_or_else(|| invalid_multipart("Every multipart part must include a name."))?
                .to_owned();
            if name.is_empty() || name.len() > limits.max_field_name_bytes {
                return Err(too_large(format!(
                    "Multipart field names must be 1–{} bytes.",
                    limits.max_field_name_bytes
                )));
            }

            let file_name = field
                .file_name()
                .filter(|value| !value.is_empty())
                .map(str::to_owned);
            if let Some(ref file_name) = file_name
                && file_name.len() > limits.max_file_name_bytes
            {
                return Err(too_large(format!(
                    "Multipart file names must be at most {} bytes.",
                    limits.max_file_name_bytes
                )));
            }
            let content_type = field.content_type().map(str::to_owned);
            let part_limit = if file_name.is_some() {
                limits.max_file_bytes
            } else {
                limits.max_text_field_bytes
            };

            let mut data = Vec::new();
            while let Some(chunk) = field.chunk().await.map_err(map_stream_error)? {
                if data.len().saturating_add(chunk.len()) > part_limit {
                    return Err(too_large(format!(
                        "Multipart field `{name}` exceeds its {part_limit}-byte limit."
                    )));
                }
                total_bytes = total_bytes.saturating_add(chunk.len());
                if total_bytes > limits.max_total_bytes {
                    return Err(too_large(format!(
                        "Multipart form exceeds the {}-byte total limit.",
                        limits.max_total_bytes
                    )));
                }
                data.extend_from_slice(&chunk);
            }

            fields.push(MultipartField {
                name,
                file_name,
                content_type,
                bytes: Bytes::from(data),
            });
        }

        Ok(Self(fields))
    }
}

fn invalid_multipart(detail: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid_multipart", detail)
}

fn unsupported_multipart(detail: impl Into<String>) -> ApiError {
    ApiError::new(
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "unsupported_media_type",
        detail,
    )
}

fn too_large(detail: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large", detail)
}

fn map_axum_rejection(rejection: MultipartRejection) -> ApiError {
    let status = rejection.status();
    if status == StatusCode::UNSUPPORTED_MEDIA_TYPE {
        ApiError::new(
            status,
            "unsupported_media_type",
            "Expected a multipart/form-data request body.",
        )
    } else {
        ApiError::new(
            status,
            "invalid_multipart",
            "The multipart request body could not be parsed.",
        )
    }
}

fn map_stream_error(error: MultipartError) -> ApiError {
    if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
        ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "The multipart request body exceeds the configured body limit.",
        )
    } else {
        invalid_multipart("The multipart request body is malformed or truncated.")
    }
}
