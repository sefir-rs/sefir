//! Per-request SeaORM transaction extractor.

use std::ops::{Deref, DerefMut};

use axum::extract::FromRequestParts;
use http::request::Parts;
use sea_orm::DatabaseTransaction;
use sefir_core::{ApiError, SefirState};

use crate::db::Database;
use crate::error::DataError;

/// A request-scoped SeaORM transaction.
///
/// Extracting `Tx` begins a transaction from the [`Database`] registered in
/// application state. Execute SeaORM entity/query operations through `&*tx`
/// (it dereferences to [`DatabaseTransaction`]), then call [`Tx::commit`]
/// before returning success. Dropping a `Tx` without committing rolls the
/// transaction back, so error paths never leak partial writes.
///
/// ```no_run
/// # use sefir_core::{ApiError, Json};
/// # use sefir_data::{DataError, Tx};
/// # use sefir_data::sea_orm::ConnectionTrait;
/// # async fn handler(tx: Tx) -> Result<Json<&'static str>, ApiError> {
/// tx.execute_unprepared("UPDATE accounts SET balance = balance - 1 WHERE id = 'a1'")
///     .await
///     .map_err(DataError::from)?;
/// tx.commit().await?;
/// # Ok(Json("ok"))
/// # }
/// ```
pub struct Tx {
    tx: Option<DatabaseTransaction>,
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
        let tx = database.begin().await.map_err(|error| {
            tracing::error!(%error, "failed to begin database transaction");
            ApiError::internal("A database error occurred.")
        })?;
        Ok(Self { tx: Some(tx) })
    }
}

// `tx` is `Some` from construction until `commit`/`rollback` consume `self`, so
// no `Tx` that can still be dereferenced ever holds `None`.
#[allow(
    clippy::expect_used,
    reason = "tx is Some until commit/rollback consume self"
)]
impl Deref for Tx {
    type Target = DatabaseTransaction;

    fn deref(&self) -> &Self::Target {
        self.tx.as_ref().expect("transaction is active")
    }
}

#[allow(
    clippy::expect_used,
    reason = "tx is Some until commit/rollback consume self"
)]
impl DerefMut for Tx {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.tx.as_mut().expect("transaction is active")
    }
}

#[allow(
    clippy::expect_used,
    reason = "tx is Some until commit/rollback consume self"
)]
impl Tx {
    /// Commits the transaction.
    ///
    /// # Errors
    ///
    /// Returns [`DataError::SeaOrm`] when the commit fails (for example because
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
    /// Returns [`DataError::SeaOrm`] when the rollback fails.
    pub async fn rollback(mut self) -> Result<(), DataError> {
        let tx = self.tx.take().expect("transaction is active");
        tx.rollback().await?;
        Ok(())
    }
}
