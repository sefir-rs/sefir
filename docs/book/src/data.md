# Data layer

Enable the `data` feature and register a `Database` wrapping SeaORM
`DatabaseConnection` (PostgreSQL is the current backend):

```rust,no_run
# extern crate sefir;
use sefir::prelude::*;

# async fn build() -> Result<(), Box<dyn std::error::Error>> {
let db = Database::connect("postgres://localhost/app").await?;
db.migrate("migrations").await?;
let app = App::new()
    .state(db)
    .idempotency(Idempotency::in_memory(IdempotencyConfig::default()));
# let _ = app;
# Ok(())
# }
```

Access SeaORM directly through the re-exported `sea_orm` module and
`db.connection()` (or `&*db`):

```rust,no_run
# extern crate sefir;
use sefir::prelude::*;
use sefir::sea_orm::{ConnectionTrait, DatabaseBackend, Statement, Value};

# async fn query(db: &Database) -> Result<(), DataError> {
let statement = Statement::from_sql_and_values(
    DatabaseBackend::Postgres,
    "SELECT name FROM users WHERE id = $1",
    vec![Value::from("admin")],
);
let row = db.connection().query_one(statement).await?;
if let Some(row) = row {
    let name: String = row.try_get("", "name")?;
    let _ = name;
}
# Ok(())
# }
```

SeaORM entities (`#[derive(DeriveEntityModel)]`) and `Entity::find()` queries
accept `db.connection()` or `&tx`. `migrate` acquires a PostgreSQL advisory
lock, applies pending `*.sql` files and checksum inserts in one SeaORM
transaction, tracks SHA-256 checksums in `_sefir_schema_migrations`, and rejects
applied migrations that changed. Use `DatabaseConfig` with
`Database::connect_with_config` to set pool limits, timeouts, and SQL logging.
The SeaORM migration DSL and non-PostgreSQL backends are not wired yet.

## Transactions

Extract `Tx` in a handler. It wraps a SeaORM `DatabaseTransaction`; run
statements/entity queries through `tx` and call `tx.commit().await?` before
returning success. Dropping without commit rolls back, so error paths never
leak partial writes.

## Cursor pagination

Use `Query<PageQuery>` with `limit` and `cursor`. `PageQuery::resolve_limit()`
enforces `1..=100`; `Cursor::encode`/`Cursor::decode` produce opaque URL-safe
base64 JSON cursors; `Page<T> { items, next_cursor }` is the standard response
shape.

## Idempotency keys

Unsafe requests (`POST`, `PUT`, `PATCH`, `DELETE`) with an `Idempotency-Key`
header are fingerprinted (method, path/query, credentials, body) and their
non-5xx responses are replayed for repeats within the TTL. Reusing a key with a
different request returns `409 idempotency_conflict`. The built-in
`MemoryIdempotencyStore` is process-local and enforces configurable
`max_entries` and `max_stored_bytes` budgets. For multi-instance deployments,
use `PostgresIdempotencyStore` (call `ensure_idempotency_schema` or apply
`migrations-postgres/0002_idempotency.sql`, and schedule `purge_expired`) or
`RedisIdempotencyStore` behind the `redis-data` feature (SHA-256 keys,
single-key Lua reservations, TTL expiry). Both shared stores enforce response
size limits (`with_max_response_bytes`, default 4 MiB).

## ETags and preconditions

`ETag::content(bytes)` derives a strong SHA-256 ETag; `with_etag` attaches it.
Extract `Preconditions` to check `If-None-Match` (`is_not_modified` → `304`)
and `If-Match` (`require_if_match` → `412` or `428 precondition_required`) for
optimistic concurrency.
