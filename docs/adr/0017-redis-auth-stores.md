# ADR-0017: Redis-backed session, refresh-token, and API-key stores

- **Status:** Accepted
- **Date:** 2026-12-18
- **Deciders:** Sefir maintainers

## Context

`sefir-auth` shipped only in-memory stores, so sessions, refresh families, and
API keys were lost on restart and not shared between instances. Adding Redis
support (using the same client stack as `sefir-security`'s shared rate limiter)
provides a durable multi-instance auth state layer without moving the trait
contracts. Mutating operations (`touch`, `consume`, revocation, family wipe,
`delete_by_id`) must remain atomic across instances and must never store raw
session/refresh tokens or API keys.

## Decision

Add optional `sefir-auth` feature `redis-store` (facade feature `redis-auth`),
implemented in `redis_store.rs` with `redis` 0.32 ConnectionManager:

- `RedisSessionStore` (`SessionStore`):
  - record hash `<prefix>:session:<token_hash>` with scalar fields plus
    JSON-encoded `roles`/`scopes`; public-id index `<prefix>:session_ids`
    (id -> record key) and list set `<prefix>:session_hashes`.
  - `insert` Lua rejects duplicate token hashes; `touch` Lua updates only
    `last_seen_at`/`idle_expires_at` (preserving JSON arrays byte-for-byte);
    `delete`/`delete_by_id` clean record, index, and set atomically; `get`
    reads the hash; `list` reads all indexed records.
- `RedisRefreshTokenStore` (`RefreshTokenStore`):
  - record hash `<prefix>:refresh_token:<token_hash>` with scalar fields
    (timestamps as decimal strings, absent optional fields omitted,
    `roles`/`scopes` JSON); family set `<prefix>:refresh_family:<family_id>` of
    record keys and list set `<prefix>:refresh_hashes`.
  - `insert` Lua sets all fields and adds sets (rejects duplicate hash);
    `consume` Lua atomically checks consumed/revoked and writes
    `consumed_at`/`replaced_by`; `revoke`/`revoke_family` Lua mark
    `revoked_at`; `family_session_ids` Lua returns indexed session ids;
    `get`/`list` parse hashes.
- `RedisApiKeyStore` (`ApiKeyStore`): opaque JSON records in
  `<prefix>:api_keys` (field = public id), `HSETNX` insert, `HGET`/`HDEL`/
  `HVALS` get/list/delete (no Lua needed; never stores raw keys).
- Constructors: `connect(url)` (invalid URL -> `AuthError::Config`, connection
  failure -> `AuthError::Store`) and `from_manager(ConnectionManager)`;
  `with_prefix(prefix)` (default `sefir:auth`). `Debug` prints prefix only;
  Redis URLs/credentials are never formatted. Records contain hashes/public
  ids only. All trait ops map Redis errors to `AuthError::Store`.
- `within` test: opt-in live integration test in CI's Redis service verifies
  session insert/get/touch/list/delete_by_id, refresh consume replay + family
  sessions + family revoke + list, API-key insert duplicate/get/list/delete.

## Consequences

- Multiple Sefir instances can share sessions, refresh families, and API keys
  with atomic mutations. Managers still enforce expiry; stores have no
  per-record TTL because records are Redis hashes/sets, so operators must run
  periodic cleanup/`HDEL`/`ZREM` jobs for expired records and family sets.
- Multi-key Lua scripts and family sets assume a single Redis primary or a
  Cluster connection where keys share a slot; prefixing with an explicit hash
  tag is the operator's responsibility for Cluster. Redis auth/network
  configuration is outside Sefir; use TLS/authenticated Redis in production.
- PostgreSQL-backed auth stores (now SeaORM-based, ADR-0018/ADR-0020), shared
  recent-auth storage, durable MFA/KMS key lifecycle, and automatic cleanup
  jobs remain future work; `examples/` stay
  in-memory for self-contained local tests.
- `redis` was already in the dependency lock via `sefir-security`; enabling
  the feature adds only the Redis client to `sefir-auth` (no new license or
  advisory surface beyond existing Redis dependencies).
