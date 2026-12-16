//! Cursor pagination helpers.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sefir_core::ApiError;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// Default page size when the client does not pass `limit`.
pub const DEFAULT_PAGE_LIMIT: u32 = 20;
/// Maximum accepted page size.
pub const MAX_PAGE_LIMIT: u32 = 100;
/// Maximum encoded cursor length accepted from clients.
pub const MAX_CURSOR_BYTES: usize = 2048;

/// Query-string pagination parameters.
///
/// Deserialize it with the regular Sefir `Query` extractor:
///
/// ```
/// use sefir_data::{Cursor, PageQuery};
/// use serde::{Deserialize, Serialize};
///
/// #[derive(Serialize, Deserialize)]
/// struct PostCursor {
///     created_at: i64,
///     id: String,
/// }
///
/// let query = PageQuery { limit: Some(10), cursor: None };
/// assert_eq!(query.resolve_limit().expect("valid limit"), 10);
/// let encoded = Cursor::encode(&PostCursor { created_at: 1, id: "p1".to_owned() }).expect("encode");
/// let decoded: PostCursor = Cursor::decode(&encoded).expect("decode");
/// assert_eq!(decoded.id, "p1");
/// ```
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageQuery {
    /// Requested page size (defaults to 20, capped at 100).
    #[serde(default)]
    pub limit: Option<u32>,
    /// Opaque cursor from the previous page's `next_cursor`.
    #[serde(default)]
    pub cursor: Option<String>,
}

impl PageQuery {
    /// Resolves and validates `limit`, returning `400 invalid_limit` outside
    /// `1..=100`.
    ///
    /// # Errors
    ///
    /// Returns `400 invalid_limit` when the supplied limit is zero or above
    /// [`MAX_PAGE_LIMIT`].
    pub fn resolve_limit(&self) -> Result<u32, ApiError> {
        let limit = self.limit.unwrap_or(DEFAULT_PAGE_LIMIT);
        if limit == 0 || limit > MAX_PAGE_LIMIT {
            return Err(ApiError::new(
                http::StatusCode::BAD_REQUEST,
                "invalid_limit",
                format!("limit must be between 1 and {MAX_PAGE_LIMIT}"),
            ));
        }
        Ok(limit)
    }

    /// Decodes the cursor as `T` when present.
    ///
    /// # Errors
    ///
    /// Returns `400 invalid_cursor` when the cursor is malformed or not valid
    /// JSON for `T`.
    pub fn decode_cursor<T: DeserializeOwned>(&self) -> Result<Option<T>, ApiError> {
        self.cursor.as_deref().map(Cursor::decode).transpose()
    }
}

/// A page of results plus the opaque cursor for the next page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page<T> {
    /// Items in this page.
    pub items: Vec<T>,
    /// Cursor to request the next page, or `None` when this is the last page.
    pub next_cursor: Option<String>,
}

impl<T> Page<T> {
    /// Creates a page with an optional next cursor.
    #[must_use]
    pub fn new(items: Vec<T>, next_cursor: Option<String>) -> Self {
        Self { items, next_cursor }
    }

    /// Maps the items while preserving the cursor.
    pub fn map<U>(self, mut f: impl FnMut(T) -> U) -> Page<U> {
        Page {
            items: self.items.into_iter().map(&mut f).collect(),
            next_cursor: self.next_cursor,
        }
    }
}

/// Opaque cursor encoding/decoding.
pub struct Cursor;

impl Cursor {
    /// Encodes a serializable cursor value as URL-safe base64 JSON.
    ///
    /// # Errors
    ///
    /// Returns `400 invalid_cursor` only for internal serialization failures
    /// (practically infallible for derived `Serialize` types).
    pub fn encode<T: Serialize>(value: &T) -> Result<String, ApiError> {
        let bytes = serde_json::to_vec(value).map_err(|error| {
            tracing::error!(%error, "failed to serialize cursor");
            ApiError::new(
                http::StatusCode::BAD_REQUEST,
                "invalid_cursor",
                "The cursor could not be encoded.",
            )
        })?;
        Ok(URL_SAFE_NO_PAD.encode(bytes))
    }

    /// Decodes a cursor produced by [`Cursor::encode`].
    ///
    /// # Errors
    ///
    /// Returns `400 invalid_cursor` when the cursor is too long, not valid
    /// base64url, or not valid JSON for `T`.
    pub fn decode<T: DeserializeOwned>(cursor: &str) -> Result<T, ApiError> {
        if cursor.is_empty() || cursor.len() > MAX_CURSOR_BYTES {
            return Err(invalid_cursor());
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(cursor)
            .map_err(|_| invalid_cursor())?;
        serde_json::from_slice(&bytes).map_err(|_| invalid_cursor())
    }
}

fn invalid_cursor() -> ApiError {
    ApiError::new(
        http::StatusCode::BAD_REQUEST,
        "invalid_cursor",
        "The pagination cursor is invalid or expired.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Key {
        id: i64,
    }

    #[test]
    fn cursor_round_trips_and_rejects_tampering() {
        let encoded = Cursor::encode(&Key { id: 42 }).expect("encode");
        let decoded: Key = Cursor::decode(&encoded).expect("decode");
        assert_eq!(decoded, Key { id: 42 });
        assert_eq!(
            Cursor::decode::<Key>("not base64!").unwrap_err().code(),
            "invalid_cursor"
        );
        assert_eq!(
            Cursor::decode::<Key>("").unwrap_err().code(),
            "invalid_cursor"
        );
        let huge = "a".repeat(MAX_CURSOR_BYTES + 1);
        assert_eq!(
            Cursor::decode::<Key>(&huge).unwrap_err().code(),
            "invalid_cursor"
        );
    }

    #[test]
    fn page_query_enforces_limit_bounds_and_decodes_cursor() {
        let query = PageQuery {
            limit: Some(0),
            cursor: None,
        };
        assert_eq!(query.resolve_limit().unwrap_err().code(), "invalid_limit");
        let query = PageQuery {
            limit: Some(101),
            cursor: None,
        };
        assert_eq!(query.resolve_limit().unwrap_err().code(), "invalid_limit");
        let encoded = Cursor::encode(&Key { id: 7 }).expect("encode");
        let query = PageQuery {
            limit: None,
            cursor: Some(encoded),
        };
        assert_eq!(query.resolve_limit().expect("limit"), DEFAULT_PAGE_LIMIT);
        assert_eq!(
            query.decode_cursor::<Key>().expect("cursor"),
            Some(Key { id: 7 })
        );
    }
}
