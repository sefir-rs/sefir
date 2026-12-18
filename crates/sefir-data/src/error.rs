//! Error type shared by data-layer helpers.

use std::fmt;

use sefir_core::ApiError;

/// Error returned by [`crate::Database`] and related helpers.
#[derive(Debug)]
pub enum DataError {
    /// Underlying SeaORM/database error.
    SeaOrm(sea_orm::DbErr),
    /// Migration discovery, checksum, or execution error.
    Migration(String),
    /// Invalid pool configuration or missing application state.
    Config(String),
    /// Shared store backend failure (for example Redis or response encoding).
    Store(String),
}

impl fmt::Display for DataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SeaOrm(error) => write!(f, "database error: {error}"),
            Self::Migration(message) => write!(f, "migration error: {message}"),
            Self::Config(message) => write!(f, "database configuration error: {message}"),
            Self::Store(message) => write!(f, "data store error: {message}"),
        }
    }
}

impl std::error::Error for DataError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SeaOrm(error) => Some(error),
            Self::Migration(_) | Self::Config(_) | Self::Store(_) => None,
        }
    }
}

impl From<sea_orm::DbErr> for DataError {
    fn from(error: sea_orm::DbErr) -> Self {
        Self::SeaOrm(error)
    }
}

impl DataError {
    /// Converts this error into a sanitized `500` Problem Details response,
    /// logging the underlying detail server-side.
    #[must_use]
    pub fn into_api_error(self) -> ApiError {
        tracing::error!(error = %self, "database operation failed");
        ApiError::internal("A database error occurred.")
    }
}

impl From<DataError> for ApiError {
    fn from(error: DataError) -> Self {
        error.into_api_error()
    }
}

/// Convenience alias for handler results that may fail with [`DataError`].
pub type DataResult<T> = Result<T, DataError>;
