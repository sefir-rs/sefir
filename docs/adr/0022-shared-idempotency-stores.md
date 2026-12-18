# ADR-0022: Shared Redis and PostgreSQL idempotency stores

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Sefir maintainers

## Context

`IdempotencyStore` originally shipped with only `MemoryIdempotencyStore`.
The memory store is process-local, so replay protection broke across restarts
and multiple instances even though the middleware and credentials scope were
already production-oriented. The roadmap asked for shared Redis and SeaORM/
PostgreSQL implementations with atomic reservations, expiry, conflict
detection, and bounded responses.

## Decision

- Add `PostgresIdempotencyStore` in `sefir-data` (default PostgreSQL backend,
  no extra feature) with embedded schema `IDEMPOTENCY_SCHEMA_SQL` /
  `ensure_idempotency_schema` and migration
  `migrations-postgres/0002_idempotency.sql`.
  - `begin` executes a conditional `INSERT ... ON CONFLICT DO UPDATE ... WHERE
    expires_at <= now RETURNING scope_key`; an existing unexpired row is read
    back to replay a completed response or return a conflict for a mismatched
    fingerprint or in-flight reservation.
  - `complete` is a guarded `UPDATE` that only transitions an unexpired
    in-flight row and refreshes `expires_at = now + ttl_secs`.
  - `release` deletes only in-flight rows, so it can never remove a completed
    replay record. `purge_expired[_at]` removes expired rows.
- Add `RedisIdempotencyStore` behind `sefir-data` feature `redis` (facade
  feature `redis-data`). Each scope is a SHA-256-addressed Redis hash with
  single-key Lua scripts for atomic `begin`, `complete`, and `release`; keys
  carry a millisecond TTL refreshed on completion. Single-key scripts work on a
  single primary or Redis Cluster.
- Both shared stores bound the accepted response size
  (`with_max_response_bytes`, default 4 MiB) and encode stored responses as
  compact base64 JSON through internal wire helpers. Store errors are
  fail-closed and map to sanitized `500` Problem Details through `DataError`.
- Expose `RedisIdempotencyStore`/`PostgresIdempotencyStore` from `sefir-data`
  and its facade re-exports; `Database::migrate` can apply the SQL migration
  or an application can call `ensure_idempotency_schema` at startup.

## Consequences

- Live integration tests (`#[ignore]` unless `REDIS_URL`/`DATABASE_URL` are
  set; wired into CI's service job) cover in-flight conflicts, fingerprint
  conflicts, release/complete semantics, replay round-trips across separate
  clients, TTL/purge expiry, and size limits.
- Redis uses TTL expiry (no scan/purge needed); PostgreSQL rows are ignored at
  expiry immediately and operators should schedule `purge_expired` to reclaim
  storage. Neither store enforces a global cross-key byte budget like the
  memory store; the middleware's response limit and per-row limit bound each
  value, and operators size Redis/PostgreSQL storage for key cardinality.
- No observability metrics are emitted by the stores yet; middleware logs store
  failures server-side.
