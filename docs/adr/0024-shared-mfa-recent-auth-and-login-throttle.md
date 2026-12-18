# ADR-0024: Shared MFA challenges, recent-auth, and login-throttle stores

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Sefir maintainers

## Context

MFA challenges, recent re-authentication windows, and per-account login
lockout were process-local (or only had Redis implementations for recent-auth
and throttling). Multi-instance deployments could reuse a consumed challenge on
another instance, lose lockout state, or miss recent re-authentication. The
2026-12-18 review asked for async stores with atomic consume, capacity bounds,
PostgreSQL equivalents, and wiring shared backends into examples/templates.

## Decision

- Add async `MfaChallengeStore` (`insert`, atomic `consume`, `pending_count`,
  `purge_expired_at`) and `MfaChallengeService` (hashed single-use tokens,
  configured TTL, redacted issuance output). Keep the synchronous
  `MfaChallengeManager` for process-local use.
- Implement `MemoryMfaChallengeStore` (100,000 default capacity),
  `RedisMfaChallengeStore` (`redis-auth`; single-key data + sorted-set expiry
  index, Lua capacity/duplicate checks, GET/DEL consume), and
  `PostgresMfaChallengeStore` (`postgres-auth`; `sefir_mfa_challenges` table,
  advisory-lock-serialized capacity checks, `DELETE ... RETURNING` consume).
  All enforce expiry and fail closed at capacity.
- Add `PostgresRecentAuth` (`sefir_recent_auth`, upserted absolute expiry) and
  `PostgresLoginLimiter` (`sefir_login_throttles`, hashed normalized account
  keys, database-clock time, per-account transaction advisory lock, reset on
  lockout expiry, `record_success` clear, expiry purge). Export both from
  `sefir-auth`/facade `postgres-auth`.
- Add the new tables to `AUTH_SCHEMA_SQL` via
  `migrations-postgres/0002_auth_mfa_challenges.sql`; `ensure_auth_schema` now
  runs under a transaction advisory lock so concurrent instance startups do
  not race catalog creation.
- Wire shared stores into examples:
  - `examples/secure-api` uses trait-based async throttle/challenge/recent-auth
    state; `app_with_redis(url)` and `REDIS_URL` at runtime switch sessions,
    refresh tokens, API keys, login throttle, MFA challenges, and recent-auth
    windows to Redis-backed stores while TOTP factors/todos remain demo memory.
  - `examples/production` and the `production` template use
    `RedisLoginLimiter`/`RedisRecentAuth` when `REDIS_URL` is set, otherwise
    `PostgresLoginLimiter`/`PostgresRecentAuth`; login throttles failures,
    clears on success, returns `429 login_throttled`, clears recent-auth on
    logout, and the scheduled cleanup task purges expired Postgres recent-auth,
    throttle, and MFA rows.

## Consequences

- Live ignored tests cover Redis/PostgreSQL MFA atomic consume, replay,
  capacity, and expiry; PostgreSQL recent-auth windows and login lockout/reset;
  secure-api's Redis test exercises shared throttle, sessions, and recent-auth
  across two independent app routers. CI integration-db runs these tests.
- Redis MFA uses a sorted-set index plus data keys (multi-key Lua assumes one
  Redis primary/shared slot, like other Redis auth stores); Redis handles TTL
  expiry, PostgreSQL requires scheduled `purge_expired` for reclamation.
- TOTP enrollment secrets/recovery hashes in `examples/secure-api` and
  production users stay application-owned/test-only; KMS key-provider
  abstraction and key rotation remain follow-up work.
