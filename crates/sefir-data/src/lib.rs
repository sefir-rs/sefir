//! Data-layer helpers for Sefir built on SeaORM: connection pool wrapper,
//! SQL migrations, transactions, cursor pagination, idempotency keys, and ETag
//! preconditions.
//!
//! Enable the facade's `data` feature and register a [`Database`] on the
//! application state; handlers can then extract [`Tx`] for transactions,
//! call SeaORM entity/query APIs through [`Database::connection`] (or `&*tx`),
//! use [`PageQuery`] for cursor pagination and [`Preconditions`] for
//! `If-Match` / `If-None-Match` checks, and attach [`idempotency_middleware`]
//! or `App::idempotency(...)` for replay-safe mutations.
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
//! With the facade's `data` feature enabled, register the connection with
//! `App::new().state(db).idempotency(idempotency)`. Multi-instance deployments
//! can swap [`MemoryIdempotencyStore`] for [`PostgresIdempotencyStore`] or,
//! with the `redis` feature (facade `redis-data`), `RedisIdempotencyStore`.

#![doc(html_root_url = "https://docs.rs/sefir-data/0.1.0")]

/// Re-export of SeaORM for building entities and queries in applications.
pub use sea_orm;

pub mod db;
pub mod error;
pub mod etag;
pub mod idempotency;
pub mod pagination;
pub mod postgres_idempotency;
#[cfg(feature = "redis")]
pub mod redis_idempotency;
pub mod tx;

pub use db::{Database, DatabaseConfig};
pub use error::{DataError, DataResult};
pub use etag::{ETag, Preconditions, not_modified, with_etag};
pub use idempotency::{
    Idempotency, IdempotencyBegin, IdempotencyConfig, IdempotencyStore, MemoryIdempotencyStore,
    StoredResponse, idempotency_middleware,
};
pub use pagination::{
    Cursor, DEFAULT_PAGE_LIMIT, MAX_CURSOR_BYTES, MAX_PAGE_LIMIT, Page, PageQuery,
};
pub use postgres_idempotency::{
    IDEMPOTENCY_SCHEMA_SQL, PostgresIdempotencyStore, ensure_idempotency_schema,
};
#[cfg(feature = "redis")]
pub use redis_idempotency::RedisIdempotencyStore;
pub use tx::Tx;
