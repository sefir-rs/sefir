# ADR-0018: PostgreSQL/SQLx-backed session, refresh-token, and API-key stores

- **Status:** Accepted (implementation superseded by ADR-0020)
- **Date:** 2026-12-18
- **Deciders:** Sefir maintainers

> **Implementation note:** ADR-0020 migrates these stores from direct SQLx
> `AnyPool` queries to SeaORM `Statement`/`ConnectionTrait` operations and
> renames the `sefir-auth` feature to `sea-orm-store` (`sqlx-store` remains a
> compatibility alias). The schema, atomicity rules, and stored fields below
> are unchanged.

## Context

Redis stores cover multi-instance shared state, but many deployments use their
existing PostgreSQL database as the durable auth store and need transaction
consistency with application data. `sefir-data` already pins a compatible
SQLx AnyPool/PostgreSQL stack, so the auth stores can reuse it instead of adding
another SQLx dependency version.

## Decision

Add optional `sefir-auth` feature `sqlx-store` (facade feature
`postgres-auth`, implies `auth`) with `PostgresSessionStore`,
`PostgresRefreshTokenStore`, and `PostgresApiKeyStore` wrapping a
`sefir_data::Database` (`AnyPool`):

- Schema: `crates/sefir-auth/migrations-postgres/0001_auth_stores.sql` (also
  exported as `AUTH_SCHEMA_SQL`):
  - `sefir_sessions(token_hash PK, id UNIQUE, subject, roles/scopes JSON text,
    created_at, last_seen_at, idle_expires_at, absolute_expires_at, csrf_hash)`
  - `sefir_refresh_tokens(token_hash PK, family_id indexed, subject, roles/scopes
    JSON text, created_at, expires_at, consumed_at, replaced_by, revoked_at,
    session_id)`
  - `sefir_api_keys(id PK, key_hash, subject, roles/scopes JSON text,
    created_at, expires_at)`
  - timestamps are `BIGINT` Unix seconds converted with checked `i64`/`u64`
    helpers; only hashes, public ids, JSON role/scope arrays, and timestamps
    are stored (never raw tokens/keys).
- `ensure_auth_schema(&Database)` applies the embedded statements (idempotent
  `CREATE TABLE/INDEX IF NOT EXISTS`); deployments can instead run the file via
  `Database::migrate`.
- Sessions: `insert` uses `ON CONFLICT DO NOTHING` and rejects duplicates;
  `touch` updates only timestamp columns; `delete`/`delete_by_id` remove rows;
  `list` orders by `created_at, id`.
- Refresh tokens: `insert` rejects duplicate hashes; `consume` is an atomic
  conditional `UPDATE ... WHERE consumed_at IS NULL AND revoked_at IS NULL`;
  `revoke` and `revoke_family` are conditional updates (family indexed);
  `family_session_ids` uses `SELECT DISTINCT session_id ... ORDER BY`;
  `get`/`list` parse rows with checked helpers.
- API keys: `insert` uses `ON CONFLICT (id) DO NOTHING`; `get`/`delete`/`list`
  use parameterized queries. All SQL inputs are bound parameters.
- Errors map SQLx failures to `AuthError::Store`; `Debug` for each store is
  custom and prints only the store type (never the database handle, URL, or
  credentials).

## Consequences

- Live PostgreSQL integration test (`postgres_stores_roundtrip_and_atomic_operations`,
  ignored unless `DATABASE_URL` is set; CI integration job sets it) covers
  schema idempotency, duplicate rejection, session touch/delete_by_id/list,
  refresh consume replay/family sessions/family revoke/list, API key expiry
  field roundtrip and deletion. Verified locally against `postgres:17-alpine`.
- Stores require callers to apply the schema and clean expired rows
  (`DELETE ... WHERE idle_expires_at <= now` etc.); no automatic cleanup job
  ships yet. Cross-instance atomicity relies on PostgreSQL row-level
  conditional updates; transactions spanning auth state and app tables are the
  application's responsibility (can use `sefir-data::Tx`).
- SQLx `AnyPool` currently supports only PostgreSQL in Sefir (SQLite/MySQL
  deferred with SQLx/MSRV constraints); table names are fixed `sefir_*`
  (use schema/search_path for isolation).
- Shared recent-auth/limiter persistence and identity/DB-store integration in
  the production template remain future work.
