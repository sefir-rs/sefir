//! Data-layer helpers for Sefir: SQLx pools, migrations, transactions,
//! cursor pagination, idempotency keys, and ETag preconditions.
//!
//! Enable the facade's `data` feature and register a [`Database`] on the
//! application state; handlers can then extract [`Tx`] for transactions,
//! [`PageQuery`] for cursor pagination, [`Preconditions`] for `If-Match` /
//! `If-None-Match` checks, and attach [`idempotency_middleware`] or
//! `App::idempotency(...)` for replay-safe mutations.
//!
//! ```no_run
//! use sefir_data::{Database, Idempotency, IdempotencyConfig};
//!
//! # async fn build() -> Result<(), Box<dyn std::error::Error>> {
//! let db = Database::connect("postgres://localhost/app").await?;
//! db.migrate("migrations").await?;
//! let idempotency = Idempotency::in_memory(IdempotencyConfig::default());
//! # let _ = idempotency;
//! # Ok(())
//! # }
//! ```
//!
//! With the facade's `data` feature enabled, register the pool with
//! `App::new().state(db).idempotency(idempotency)`.

#![doc(html_root_url = "https://docs.rs/sefir-data/0.1.0")]

/// Re-export of the SQLx core crate used by `sefir-data`.
///
/// Common helpers are available under `sqlx::query::query`, `sqlx::query_scalar::query_scalar`,
/// and `sqlx::row::Row`; driver features are managed by this crate.
pub use sqlx;

pub mod db;
pub mod error;
pub mod etag;
pub mod idempotency;
pub mod pagination;
pub mod tx;

pub use db::Database;
pub use error::{DataError, DataResult};
pub use etag::{ETag, Preconditions, not_modified, with_etag};
pub use idempotency::{
    Idempotency, IdempotencyBegin, IdempotencyConfig, IdempotencyStore, MemoryIdempotencyStore,
    StoredResponse, idempotency_middleware,
};
pub use pagination::{
    Cursor, DEFAULT_PAGE_LIMIT, MAX_CURSOR_BYTES, MAX_PAGE_LIMIT, Page, PageQuery,
};
pub use tx::Tx;
