# ADR-0020: SeaORM for the data layer and PostgreSQL auth stores

- **Status:** Accepted
- **Date:** 2026-12-18
- **Deciders:** Sefir maintainers

## Context

`sefir-data` originally wrapped SQLx `AnyPool` directly. PostgreSQL auth
stores and the production example/template then used SQLx query builders and
`AnyRow` row extraction. This required direct knowledge of SQLx pooling,
driver features, and row mapping throughout application code. Sefir should
provide a higher-level database abstraction while retaining parameterized SQL
migrations for existing schemas and proven conditional-update atomicity.

SeaORM 1.1.x supports the workspace MSRV (Rust 1.89) and uses the existing
SQLx 0.8 PostgreSQL driver internally, so adopting it does not add a second
SQL stack. SeaORM 2.x currently requires Rust 1.94 and cannot be used without
raising the MSRV.

## Decision

- `sefir-data` depends on `sea-orm` 1.1.x with default features disabled and
  `macros`, `runtime-tokio-rustls`, and `sqlx-postgres` enabled. It does not
  depend on SQLx directly.
- `Database` wraps `sea_orm::DatabaseConnection`:
  - `connect`/`connect_with_size` configure SeaORM `ConnectOptions` and return
    `DataError::SeaOrm` on connection failures;
  - `connection()`/`AsRef`/`Deref` expose the SeaORM connection for entities,
    `Statement`s, and `ConnectionTrait` operations;
  - `ping`, `begin`, and `close` delegate to SeaORM;
  - `migrate(dir)` still applies `*.sql` files in filename order, now inside
    SeaORM transactions via `execute_unprepared`, tracking SHA-256 checksums in
    `_sefir_schema_migrations` and rejecting changed applied migrations.
- `Tx` wraps `sea_orm::DatabaseTransaction` and dereferences to it for SeaORM
  queries/entity operations. `commit` is explicit; dropping without commit
  rolls back.
- `sea_orm` is re-exported at `sefir_data::sea_orm`, `sefir::sea_orm`, and the
  `sefir` prelude under the `data` feature. Public data operations use SeaORM
  `Statement::from_sql_and_values` with `Value` bindings and
  `execute`/`query_one`/`query_all`; user input is never interpolated into SQL.
- PostgreSQL auth stores (`sefir-auth`, facade feature `postgres-auth`) keep
  the same `sefir_*` schema and atomic SQL semantics but execute through
  SeaORM `ConnectionTrait` with `DatabaseBackend::Postgres` statements and
  `QueryResult::try_get`. The `sefir-auth` feature is renamed
  `sea-orm-store`; `sqlx-store` remains as a compatibility alias.
- `examples/production` and the `production` CLI template use SeaORM statements
  through `Database`/`Tx` for bootstrap seeding, login lookup, item listing, and
  transactional item creation.
- `sefir-auth`'s PostgreSQL stores still support only PostgreSQL; MySQL/SQLite
  SeaORM backend features are not enabled yet.

## Consequences

- Application code and framework crates express database work through SeaORM's
  connection, transaction, entity, statement, and query-result APIs. SQLx is
  only a transitive dependency of SeaORM.
- Existing databases and the embedded auth migration remain compatible; the
  live PostgreSQL tests, production example smoke flow, and generated
  production template compile check were run against this integration.
- SeaORM 1.1.x is pinned for MSRV 1.89. Upgrading to SeaORM 2.x requires raising
  the workspace MSRV to at least 1.94.
- SQL-file migrations remain the migration mechanism; adopting
  `sea-orm-migration` entities/migrator and multi-backend features is future
  work.
