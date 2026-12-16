//! Error type shared by data-layer helpers.

use std::fmt;

use sefir_core::ApiError;

/// Error returned by [`crate::Database`] and related helpers.
#[derive(Debug)]
pub enum DataError {
    /// Underlying SQLx error.
    Sqlx(sqlx::Error),
    /// Migration loading or execution error.
    Migrate(sqlx::migrate::MigrateError),
    /// Invalid pool configuration or missing application state.
    Config(String),
}

impl fmt::Display for DataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlx(error) => write!(f, "database error: {error}"),
            Self::Migrate(error) => write!(f, "migration error: {error}"),
            Self::Config(message) => write!(f, "database configuration error: {message}"),
        }
    }
}

impl std::error::Error for DataError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sqlx(error) => Some(error),
            Self::Migrate(error) => Some(error),
            Self::Config(_) => None,
        }
    }
}

impl From<sqlx::Error> for DataError {
    fn from(error: sqlx::Error) -> Self {
        Self::Sqlx(error)
    }
}

impl From<sqlx::migrate::MigrateError> for DataError {
    fn from(error: sqlx::migrate::MigrateError) -> Self {
        Self::Migrate(error)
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
