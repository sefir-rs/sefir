//! Per-request transaction extractor.

use std::ops::{Deref, DerefMut};

use axum::extract::FromRequestParts;
use http::request::Parts;
use sefir_core::{ApiError, SefirState};
use sqlx::any::{Any, AnyConnection};
use sqlx::transaction::Transaction;

use crate::db::Database;
use crate::error::DataError;

/// A request-scoped database transaction.
///
/// Extracting `Tx` begins a transaction from the [`Database`] registered in
/// application state. Execute queries through `&mut *tx` (it dereferences to
/// the database connection), then call [`Tx::commit`] before returning success.
/// Dropping a `Tx` without committing rolls the transaction back, so error
/// paths never leak partial writes.
///
/// ```no_run
/// # use sefir_core::{ApiError, Json};
/// # use sefir_data::{DataError, Tx};
/// # use sefir_data::sqlx::query::query;
/// # async fn handler(mut tx: Tx) -> Result<Json<&'static str>, ApiError> {
/// query("UPDATE accounts SET balance = balance - 1 WHERE id = $1")
///     .bind("a1")
///     .execute(&mut *tx)
///     .await
///     .map_err(DataError::from)?;
/// tx.commit().await?;
/// # Ok(Json("ok"))
/// # }
/// ```
pub struct Tx {
    tx: Option<Transaction<'static, Any>>,
}

impl std::fmt::Debug for Tx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tx")
            .field("active", &self.tx.is_some())
            .finish()
    }
}

impl FromRequestParts<SefirState> for Tx {
    type Rejection = ApiError;

    async fn from_request_parts(_parts: &mut Parts, state: &SefirState) -> Result<Self, ApiError> {
        let database = state.get::<Database>().ok_or_else(|| {
            tracing::error!(
                "Tx extractor used but no sefir_data::Database is registered in application state"
            );
            ApiError::internal("The database is not configured.")
        })?;
        let tx = database.pool().begin().await.map_err(|error| {
            tracing::error!(%error, "failed to begin database transaction");
            ApiError::internal("A database error occurred.")
        })?;
        Ok(Self { tx: Some(tx) })
    }
}

impl Deref for Tx {
    type Target = AnyConnection;

    fn deref(&self) -> &Self::Target {
        self.tx.as_ref().expect("transaction is active")
    }
}

impl DerefMut for Tx {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.tx.as_mut().expect("transaction is active")
    }
}

impl Tx {
    /// Commits the transaction.
    ///
    /// # Errors
    ///
    /// Returns [`DataError::Sqlx`] when the commit fails (for example because
    /// a deferred constraint was violated).
    pub async fn commit(mut self) -> Result<(), DataError> {
        let tx = self.tx.take().expect("transaction is active");
        tx.commit().await?;
        Ok(())
    }

    /// Rolls the transaction back explicitly.
    ///
    /// # Errors
    ///
    /// Returns [`DataError::Sqlx`] when the rollback fails.
    pub async fn rollback(mut self) -> Result<(), DataError> {
        let tx = self.tx.take().expect("transaction is active");
        tx.rollback().await?;
        Ok(())
    }
}
