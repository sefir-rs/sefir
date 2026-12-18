//! Disk-spooled multipart uploads and upload content validation helpers.
//!
//! [`SpooledMultipart`] is the low-memory counterpart of [`crate::Multipart`]:
//! text fields stay in bounded memory while file fields stream to uniquely
//! named temporary files under a configurable directory. Each
//! [`SpooledFile`] removes its temporary file on drop unless persisted with
//! [`SpooledFile::persist`]. Register [`SpooledMultipartConfig`] with
//! `App::state(...)` to choose the directory or tighten limits.
//!
//! Request decompression is intentionally unsupported: the security middleware
//! rejects non-identity `Content-Encoding` with `415
//! unsupported_content_encoding`, so compressed-body bomb handling is not
//! reachable. Use [`validate_upload_content`] and [`sanitize_file_name`] before
//! trusting or storing client file metadata.

use std::fmt;
use std::fs::File as StdFile;
use std::io::Read;
use std::path::{Path, PathBuf};

use axum::body::Bytes;
use axum::extract::multipart::{MultipartError, MultipartRejection};
use axum::extract::{FromRequest, Multipart as AxumMultipart, Request};
use http::{StatusCode, header};
use tokio::io::AsyncWriteExt;

use crate::error::ApiError;
use crate::state::SefirState;

const DEFAULT_MAX_FIELDS: usize = 32;
const DEFAULT_MAX_FIELD_NAME_BYTES: usize = 128;
const DEFAULT_MAX_FILE_NAME_BYTES: usize = 255;
const DEFAULT_MAX_TEXT_FIELD_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_FILE_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;
const MAX_SAFE_FILE_NAME_CHARS: usize = 128;

/// Configuration for [`SpooledMultipart`].
///
/// Register a custom value with `App::state(SpooledMultipartConfig { ... })`;
/// otherwise the default directory (`<temp_dir>/sefir-uploads`) and default
/// limits apply. The directory is created on demand with `0700`-friendly Unix
/// permissions when possible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpooledMultipartConfig {
    /// Directory where temporary file parts are written.
    pub directory: PathBuf,
    /// Maximum number of parts (text and file fields combined).
    pub max_fields: usize,
    /// Maximum bytes in a part `name`.
    pub max_field_name_bytes: usize,
    /// Maximum bytes in a client-supplied `filename`.
    pub max_file_name_bytes: usize,
    /// Maximum bytes in one text field (no filename).
    pub max_text_field_bytes: usize,
    /// Maximum bytes in one file field.
    pub max_file_bytes: usize,
    /// Maximum bytes across all text and file parts.
    pub max_total_bytes: usize,
}

impl Default for SpooledMultipartConfig {
    fn default() -> Self {
        Self {
            directory: std::env::temp_dir().join("sefir-uploads"),
            max_fields: DEFAULT_MAX_FIELDS,
            max_field_name_bytes: DEFAULT_MAX_FIELD_NAME_BYTES,
            max_file_name_bytes: DEFAULT_MAX_FILE_NAME_BYTES,
            max_text_field_bytes: DEFAULT_MAX_TEXT_FIELD_BYTES,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
        }
    }
}

impl SpooledMultipartConfig {
    /// Creates a configuration using `directory` and default limits.
    #[must_use]
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
            ..Self::default()
        }
    }
}

/// A file part streamed to a temporary file.
///
/// Dropping the value removes the temporary file unless [`Self::persist`] was
/// called. `Debug` shows metadata only, never file bytes.
pub struct SpooledFile {
    field_name: String,
    file_name: String,
    content_type: Option<String>,
    path: Option<PathBuf>,
    size: u64,
}

impl fmt::Debug for SpooledFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpooledFile")
            .field("field_name", &self.field_name)
            .field("file_name", &self.file_name)
            .field("safe_file_name", &sanitize_file_name(&self.file_name))
            .field("content_type", &self.content_type)
            .field("size", &self.size)
            .field("temporary", &self.path.is_some())
            .finish()
    }
}

impl SpooledFile {
    /// Multipart form field name carrying this file.
    #[must_use]
    pub fn field_name(&self) -> &str {
        &self.field_name
    }

    /// Original client-supplied filename (sanitize before display/storage).
    #[must_use]
    pub fn file_name(&self) -> &str {
        &self.file_name
    }

    /// Sanitized basename suitable for storage/display.
    #[must_use]
    pub fn safe_file_name(&self) -> String {
        sanitize_file_name(&self.file_name)
    }

    /// Declared part `Content-Type`, if any.
    #[must_use]
    pub fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }

    /// Temporary path while the file is owned by this value.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Number of bytes written.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Reads at most `max_bytes` from the start of the file (for magic/MIME
    /// validation with [`validate_upload_content`]).
    ///
    /// # Errors
    ///
    /// Returns the underlying I/O error when the temporary file cannot be
    /// opened or read.
    pub fn read_prefix(&self, max_bytes: usize) -> std::io::Result<Vec<u8>> {
        let Some(path) = &self.path else {
            return Ok(Vec::new());
        };
        let file = StdFile::open(path)?;
        let mut buffer = Vec::with_capacity(max_bytes.min(4096));
        file.take(u64::try_from(max_bytes).unwrap_or(u64::MAX))
            .read_to_end(&mut buffer)?;
        Ok(buffer)
    }

    /// Moves the temporary file to `destination`, disarming cleanup.
    ///
    /// Uses `rename` when possible and falls back to copy + remove across
    /// filesystems. The destination is overwritten if it already exists via
    /// the fallback copy; callers must choose a safe, authenticated path.
    ///
    /// # Errors
    ///
    /// Returns the underlying I/O error when moving/copying fails. The
    /// temporary file remains owned and is cleaned up on drop.
    pub fn persist(mut self, destination: impl AsRef<Path>) -> std::io::Result<()> {
        let destination = destination.as_ref();
        let Some(source) = self.path.clone() else {
            return Ok(());
        };
        match std::fs::rename(&source, destination) {
            Ok(()) => {
                self.path = None;
                Ok(())
            }
            Err(rename_error) => {
                std::fs::copy(&source, destination)?;
                std::fs::remove_file(&source).map_err(|_| rename_error)?;
                self.path = None;
                Ok(())
            }
        }
    }
}

impl Drop for SpooledFile {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// One field of a [`SpooledMultipart`].
#[derive(Debug)]
pub struct SpooledField {
    name: String,
    content_type: Option<String>,
    value: SpooledFieldValue,
}

/// Text bytes or a disk-spooled file.
#[derive(Debug)]
pub enum SpooledFieldValue {
    /// Text field bytes kept in memory (bounded by `max_text_field_bytes`).
    Text(Bytes),
    /// File part streamed to a temporary file.
    File(SpooledFile),
}

impl SpooledField {
    /// Form field name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Part `Content-Type`, when supplied.
    #[must_use]
    pub fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }

    /// Returns `true` when this field is a file part.
    #[must_use]
    pub fn is_file(&self) -> bool {
        matches!(self.value, SpooledFieldValue::File(_))
    }

    /// Returns text field bytes, or `None` for a file field.
    #[must_use]
    pub fn bytes(&self) -> Option<&[u8]> {
        match &self.value {
            SpooledFieldValue::Text(bytes) => Some(bytes),
            SpooledFieldValue::File(_) => None,
        }
    }

    /// Returns text as UTF-8, rejecting invalid encoding with `422`.
    ///
    /// # Errors
    ///
    /// Returns `422 invalid_field_encoding` for invalid UTF-8 (and for file
    /// fields, which have no text value).
    pub fn text(&self) -> Result<&str, ApiError> {
        match &self.value {
            SpooledFieldValue::Text(bytes) => std::str::from_utf8(bytes).map_err(|_| {
                ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_field_encoding",
                    format!("Multipart field `{}` is not valid UTF-8 text.", self.name),
                )
            }),
            SpooledFieldValue::File(_) => Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_field_encoding",
                format!("Multipart field `{}` is a file, not text.", self.name),
            )),
        }
    }

    /// Returns the spooled file, or `None` for a text field.
    #[must_use]
    pub fn file(&self) -> Option<&SpooledFile> {
        match &self.value {
            SpooledFieldValue::File(file) => Some(file),
            SpooledFieldValue::Text(_) => None,
        }
    }

    /// Consumes the field and returns its spooled file, if it is a file.
    #[must_use]
    pub fn into_file(self) -> Option<SpooledFile> {
        match self.value {
            SpooledFieldValue::File(file) => Some(file),
            SpooledFieldValue::Text(_) => None,
        }
    }
}

/// Parsed `multipart/form-data` request with file parts spooled to disk.
///
/// Use as the final handler extractor. Malformed forms return `400
/// invalid_multipart`, non-multipart content returns `415
/// unsupported_media_type`, and limit violations return `413
/// payload_too_large` Problem Details. Dropping the value cleans up every
/// non-persisted temporary file.
#[derive(Debug)]
pub struct SpooledMultipart {
    fields: Vec<SpooledField>,
}

impl SpooledMultipart {
    /// Returns all fields in request order.
    #[must_use]
    pub fn fields(&self) -> &[SpooledField] {
        &self.fields
    }

    /// Number of fields.
    #[must_use]
    pub fn len(&self) -> usize {
        self.fields.len()
    }

    /// Returns `true` when there are no fields.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    /// Returns the first field with `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&SpooledField> {
        self.fields.iter().find(|field| field.name == name)
    }

    /// Iterates over fields with `name`.
    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a SpooledField> + 'a {
        self.fields.iter().filter(move |field| field.name == name)
    }

    /// Returns the first file field named `name`.
    #[must_use]
    pub fn file(&self, name: &str) -> Option<&SpooledFile> {
        self.fields
            .iter()
            .find_map(|field| (field.name == name).then(|| field.file()).flatten())
    }

    /// Consumes the form and returns the first file field named `name`.
    #[must_use]
    pub fn into_file(mut self, name: &str) -> Option<SpooledFile> {
        let index = self
            .fields
            .iter()
            .position(|field| field.name == name && field.is_file())?;
        self.fields.swap_remove(index).into_file()
    }

    /// Returns the first text field named `name` as UTF-8.
    #[must_use]
    pub fn text(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|field| field.name == name && !field.is_file())
            .and_then(|field| field.bytes())
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
    }
}

impl FromRequest<SefirState> for SpooledMultipart {
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &SefirState) -> Result<Self, Self::Rejection> {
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

        let limits = state.get::<SpooledMultipartConfig>().unwrap_or_default();
        if limits.directory.as_os_str().is_empty() {
            return Err(ApiError::internal("Upload storage is not configured."));
        }
        tokio::fs::create_dir_all(&limits.directory)
            .await
            .map_err(|error| {
                tracing::error!(%error, "could not create upload directory");
                ApiError::internal("The upload could not be stored.")
            })?;

        let mut form = AxumMultipart::from_request(request, state)
            .await
            .map_err(map_axum_rejection)?;
        let mut fields: Vec<SpooledField> = Vec::new();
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

            if let Some(file_name) = file_name {
                let path = limits
                    .directory
                    .join(format!("upload-{}.part", uuid::Uuid::new_v4()));
                let mut options = tokio::fs::OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                {
                    options.mode(0o600);
                }
                let mut output = options.open(&path).await.map_err(|error| {
                    tracing::error!(%error, "could not create temporary upload file");
                    ApiError::internal("The upload could not be stored.")
                })?;
                let mut spooled = SpooledFile {
                    field_name: name.clone(),
                    file_name,
                    content_type: content_type.clone(),
                    path: Some(path),
                    size: 0,
                };
                while let Some(chunk) = field.chunk().await.map_err(map_stream_error)? {
                    let next_size = spooled.size.saturating_add(chunk.len() as u64);
                    if next_size > limits.max_file_bytes as u64 {
                        return Err(too_large(format!(
                            "Multipart field `{name}` exceeds its {}-byte limit.",
                            limits.max_file_bytes
                        )));
                    }
                    total_bytes = total_bytes.saturating_add(chunk.len());
                    if total_bytes > limits.max_total_bytes {
                        return Err(too_large(format!(
                            "Multipart form exceeds the {}-byte total limit.",
                            limits.max_total_bytes
                        )));
                    }
                    output.write_all(&chunk).await.map_err(|error| {
                        tracing::error!(%error, "temporary upload write failed");
                        ApiError::internal("The upload could not be stored.")
                    })?;
                    spooled.size = next_size;
                }
                output.flush().await.map_err(|error| {
                    tracing::error!(%error, "temporary upload flush failed");
                    ApiError::internal("The upload could not be stored.")
                })?;
                fields.push(SpooledField {
                    name,
                    content_type,
                    value: SpooledFieldValue::File(spooled),
                });
            } else {
                let mut data = Vec::new();
                while let Some(chunk) = field.chunk().await.map_err(map_stream_error)? {
                    if data.len().saturating_add(chunk.len()) > limits.max_text_field_bytes {
                        return Err(too_large(format!(
                            "Multipart field `{name}` exceeds its {}-byte limit.",
                            limits.max_text_field_bytes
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
                fields.push(SpooledField {
                    name,
                    content_type,
                    value: SpooledFieldValue::Text(Bytes::from(data)),
                });
            }
        }
        Ok(Self { fields })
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

/// Known file content families detected by magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileKind {
    /// PNG image.
    Png,
    /// JPEG image.
    Jpeg,
    /// GIF image.
    Gif,
    /// WebP image.
    Webp,
    /// PDF document.
    Pdf,
    /// ZIP archive (including Office Open XML/ODF containers).
    Zip,
    /// Gzip-compressed stream.
    Gzip,
    /// ISO Base Media/MP4 video container.
    Mp4,
}

impl FileKind {
    /// Returns the canonical MIME type for this file kind.
    #[must_use]
    pub fn mime_type(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Gif => "image/gif",
            Self::Webp => "image/webp",
            Self::Pdf => "application/pdf",
            Self::Zip => "application/zip",
            Self::Gzip => "application/gzip",
            Self::Mp4 => "video/mp4",
        }
    }

    /// Accepts common aliases for this kind's declared MIME type.
    #[must_use]
    pub fn matches_declared(self, declared: &str) -> bool {
        let declared = declared
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if declared.is_empty() || declared == "application/octet-stream" {
            return true;
        }
        match self {
            Self::Jpeg => matches!(
                declared.as_str(),
                "image/jpeg" | "image/jpg" | "image/pjpeg"
            ),
            Self::Zip => matches!(
                declared.as_str(),
                "application/zip" | "application/x-zip-compressed"
            ),
            Self::Gzip => matches!(declared.as_str(), "application/gzip" | "application/x-gzip"),
            Self::Mp4 => matches!(declared.as_str(), "video/mp4" | "application/mp4"),
            other => declared == other.mime_type(),
        }
    }
}

/// Detects a supported file kind from magic bytes at the start of the file.
///
/// Returns `None` for unknown or text content; callers must reject unknown
/// content when validating uploads.
#[must_use]
pub fn detect_file_kind(bytes: &[u8]) -> Option<FileKind> {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]) {
        return Some(FileKind::Png);
    }
    if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        return Some(FileKind::Jpeg);
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some(FileKind::Gif);
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some(FileKind::Webp);
    }
    if bytes.starts_with(b"%PDF-") {
        return Some(FileKind::Pdf);
    }
    if bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x07\x08")
    {
        return Some(FileKind::Zip);
    }
    if bytes.starts_with(&[0x1f, 0x8b]) {
        return Some(FileKind::Gzip);
    }
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        return Some(FileKind::Mp4);
    }
    None
}

/// Sanitizes a client filename into a safe basename for storage/display.
///
/// Strips both `/` and `\` path components, removes control characters and
/// NULs, trims surrounding dots/spaces, limits to 128 characters, and falls
/// back to `upload` when nothing remains. Never accepts a caller-supplied path
/// directly: combine with a server-generated destination path.
#[must_use]
pub fn sanitize_file_name(input: &str) -> String {
    let base = input
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .chars()
        .filter(|ch| !ch.is_control() && *ch != '\0')
        .collect::<String>();
    let trimmed = base.trim_matches(|ch: char| ch == ' ' || ch == '.');
    let limited: String = trimmed.chars().take(MAX_SAFE_FILE_NAME_CHARS).collect();
    if limited.is_empty() || limited == "." || limited == ".." {
        "upload".to_owned()
    } else {
        limited
    }
}

/// Validates magic content and declared MIME type against an allowlist.
///
/// `head` should contain at least the first 512 bytes of the upload (use
/// [`SpooledFile::read_prefix`]). Generic `application/octet-stream` or an
/// absent `Content-Type` is allowed when magic bytes identify one of `allowed`;
/// any concrete declared MIME type must match the detected kind. Unknown magic
/// bytes or disallowed kinds return `422` Problem Details.
///
/// # Errors
///
/// Returns `422 unsupported_file_content` for undetected/disallowed content or
/// `422 content_type_mismatch` when declared type and magic bytes disagree.
pub fn validate_upload_content(
    declared_content_type: Option<&str>,
    head: &[u8],
    allowed: &[FileKind],
) -> Result<FileKind, ApiError> {
    let Some(kind) = detect_file_kind(head) else {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_file_content",
            "The uploaded file content is not an allowed file type.",
        ));
    };
    if !allowed.contains(&kind) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_file_content",
            "The uploaded file content is not an allowed file type.",
        ));
    }
    if let Some(declared) = declared_content_type
        && !kind.matches_declared(declared)
    {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "content_type_mismatch",
            "The uploaded file Content-Type does not match its content.",
        ));
    }
    Ok(kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names_are_sanitized_and_bounded() {
        assert_eq!(sanitize_file_name("photo.png"), "photo.png");
        assert_eq!(sanitize_file_name("..\\..\\Windows\\evil.exe"), "evil.exe");
        assert_eq!(sanitize_file_name("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_file_name("..."), "upload");
        assert_eq!(sanitize_file_name(" . . "), "upload");
        assert_eq!(sanitize_file_name("bad\u{0}\nname.png"), "badname.png");
        assert_eq!(sanitize_file_name("/"), "upload");
        let long = "a".repeat(300);
        assert_eq!(sanitize_file_name(&long).chars().count(), 128);
    }

    #[test]
    fn magic_detection_and_content_validation_work() {
        let png = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0];
        let pdf = b"%PDF-1.7\n";
        let webp = b"RIFF\x00\x00\x00\x00WEBP";
        let mp4 = b"\x00\x00\x00\x18ftypisom";
        assert_eq!(detect_file_kind(&png), Some(FileKind::Png));
        assert_eq!(detect_file_kind(pdf), Some(FileKind::Pdf));
        assert_eq!(detect_file_kind(webp), Some(FileKind::Webp));
        assert_eq!(detect_file_kind(mp4), Some(FileKind::Mp4));
        assert_eq!(detect_file_kind(b"hello world"), None);

        let allowed = [FileKind::Png, FileKind::Pdf];
        assert_eq!(
            validate_upload_content(Some("image/png"), &png, &allowed).expect("png"),
            FileKind::Png
        );
        assert_eq!(
            validate_upload_content(None, &png, &allowed).expect("no declared"),
            FileKind::Png
        );
        assert_eq!(
            validate_upload_content(Some("application/octet-stream"), pdf.as_slice(), &allowed)
                .expect("generic declared"),
            FileKind::Pdf
        );
        let mismatch = validate_upload_content(Some("image/png"), pdf.as_slice(), &allowed)
            .expect_err("mismatch");
        assert_eq!(mismatch.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(mismatch.code(), "content_type_mismatch");
        let disallowed =
            validate_upload_content(Some("application/pdf"), pdf.as_slice(), &[FileKind::Png])
                .expect_err("disallowed");
        assert_eq!(disallowed.code(), "unsupported_file_content");
        let unknown =
            validate_upload_content(Some("text/plain"), b"script", &allowed).expect_err("unknown");
        assert_eq!(unknown.code(), "unsupported_file_content");
        assert!(FileKind::Jpeg.matches_declared("image/jpg"));
        assert!(FileKind::Jpeg.matches_declared("image/jpeg; charset=binary"));
    }
}
