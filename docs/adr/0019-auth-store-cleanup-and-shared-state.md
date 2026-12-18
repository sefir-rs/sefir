# ADR-0019: Auth-store cleanup jobs and shared recent-auth/login-throttle backends

- **Status:** Accepted
- **Date:** 2026-12-18
- **Deciders:** Sefir maintainers

## Context

Persistent auth stores accumulate expired rows/keys/hash entries; managers
reject expired records but do not delete all of them. Multi-instance
deployments also need recent re-authentication freshness and per-account login
lockout shared across instances, not just in process memory. Existing
`RecentAuth`/`LoginLimiter` APIs are synchronous in-memory helpers used by
single-process handlers; adding async traits lets shared Redis backends coexist
without breaking those helpers.

## Decision

- Expired-record cleanup methods:
  - `RedisSessionStore::purge_expired/_at`: Lua scans `<prefix>:session_hashes`,
    deletes session hashes whose `idle_expires_at` or `absolute_expires_at` is
    `<= now`, removes set membership and the public-id index; returns count.
  - `RedisRefreshTokenStore::purge_expired/_at`: Lua scans
    `<prefix>:refresh_hashes`, deletes records with `expires_at <= now`,
    removes them from the list set and their family set; returns count.
  - `RedisApiKeyStore::purge_expired/_at`: reads records, deletes expired ids
    with `HDEL` (bounded cleanup, no Lua).
  - `PostgresSessionStore::purge_expired/_at`: `DELETE FROM sefir_sessions
    WHERE idle_expires_at <= $1 OR absolute_expires_at <= $1`.
  - `PostgresRefreshTokenStore::purge_expired/_at`: `DELETE FROM
    sefir_refresh_tokens WHERE expires_at <= $1`.
  - `PostgresApiKeyStore::purge_expired/_at`: `DELETE FROM sefir_api_keys WHERE
    expires_at IS NOT NULL AND expires_at <= $1`.
  - `_at` variants accept Unix seconds for deterministic tests; `purge_expired`
    uses the current system time.
- Async shared-state traits (always available, implemented for the in-memory
  helpers):
  - `RecentAuthStore { mark, is_fresh, revoke }` implemented for `RecentAuth`
    (delegating to inherent sync methods) and `RedisRecentAuth` (`redis-store`
    feature).
  - `LoginThrottle { check, record_failure, record_success }` implemented for
    `LoginLimiter` and `RedisLoginLimiter` (`redis-store` feature).
- `RedisRecentAuth`: keys `<prefix>:recent:<session_id>` hold the expiry Unix
  timestamp with `EX ttl` (Redis TTL removes stale keys); validates session id
  1..=256 bytes; `mark_at`/`is_fresh_at` enable deterministic tests; corrupt
  values fail closed with `AuthError::Store`; instances need synchronized
  clocks for the stored expiry comparison.
- `RedisLoginLimiter`: per-account Redis hash keyed by
  `prefix:login:<sha256(domain || normalized account)>` (account trimmed and
  lowercased; raw account names never used as keys). Lua scripts use Redis
  `TIME` for shared-clock decision making, implement same semantics as
  `LoginLimiter` (window reset, fail count → `locked_until`, lock expiry resets
  state, active lock does not extend), set key `EXPIRE` to
  `max(failure_window, lockout)+1` seconds, and clamp sub-second durations to 1
  second. `record_success` deletes the key. Invalid config (zero max/durations)
  is rejected at connection/construction.

## Consequences

- Live Redis tests (CI Redis service) cover both cleanup scripts and shared
  recent-auth/login-limiter behavior across two separate store clients,
  including normalization, account isolation, lockout expiry, success clearing,
  and invalid config. Live PostgreSQL tests cover cleanup for all three stores.
  Cleanup methods were executed against local Docker Redis 7 / PostgreSQL 17
  during development.
- Cleanup jobs are explicit methods; applications should schedule them (for
  example a periodic task) based on data volume. PostgreSQL `DELETE` of large
  expired sets can lock/scan; index expiry columns if cleanup volume grows.
- `examples/secure-api` continues to use synchronous in-memory `RecentAuth` and
  `LoginLimiter`; swapping the example/admin panel to Redis-backed traits and
  persisting recent-auth/limiter state there remains future work.
- Redis shared rate limiter already exists separately in `sefir-security`;
  PostgreSQL-backed rate limiting is not part of this change.
