# ADR-0021: Production hardening for databases, idempotency, authentication, and MCP

- **Status:** Accepted
- **Date:** 2026-12-18
- **Deciders:** Sefir maintainers

## Context

The Rust MCP review identified several hardening gaps: readiness responses
could expose internal check failures, migrations had no multi-instance lock,
pool settings were not configurable, idempotency memory was bounded only by
entry count, the production template still used in-memory sessions/audit, and
MCP had only a shared static bearer token. These changes close the first
practical slice of those gaps while keeping behaviors opt-in and testable.

## Decision

- **Database configuration and migrations:** add `DatabaseConfig`
  (`max_connections`, `min_connections`, `connect_timeout`, `idle_timeout`,
  `acquire_timeout`, `max_lifetime`, `sqlx_logging`) and
  `Database::connect_with_config`; SQL logging is off by default. `migrate`
  takes a PostgreSQL transaction-scoped advisory lock
  (`pg_advisory_xact_lock`), creates the migrations table and applies all
  pending migration files plus checksum inserts in one SeaORM transaction, so
  concurrent instances serialize and failures roll back together.
- **Idempotency budgets:** `IdempotencyConfig` adds `max_entries` (default
  10,000) and `max_stored_bytes` (default 64 MiB); the built-in memory store
  enforces both limits and returns a configuration error when full.
  `Idempotency::in_memory` passes the configured budgets to the store.
- **Production example/template persistence:** wire SeaORM
  `PostgresSessionStore`, `PostgresRefreshTokenStore`, and
  `PostgresApiKeyStore` with `ensure_auth_schema`, use `FileAuditSink` in
  production (requiring `SEFIR_AUDIT_KEY`; development may fall back to the
  memory sink with a warning), and spawn a periodic cleanup task for expired
  sessions/refresh tokens/API keys (`SEFIR_CLEANUP_INTERVAL_SECS`, default
  900s). Add audit-file volume/key configuration to Docker Compose examples.
- **MCP authorization hook:** add async `McpAuthorizer` and
  `McpConfig::authorizer`. The hook runs after the optional static bearer check
  and before JSON-RPC dispatch, allowing applications to enforce session/JWT/
  API-key/permission policy; rejected `ApiError`s return with
  `Cache-Control: no-store`. `Debug` exposes only whether a hook is configured.

## Consequences

- Live PostgreSQL tests cover concurrent migration serialization and
  `DatabaseConfig` validation; production example smoke tests confirm session
  persistence across restart, durable audit-file verification with key
  mismatch refusal, password-free audit lines, and redacted readiness output.
- The advisory lock assumes PostgreSQL (the only supported SeaORM backend at
  present), and auth-schema creation remains an idempotent startup call rather
  than part of the versioned SQL migration list.
- Cleanup runs as a spawned background task in the example/template; a
  deployable app should tie it to graceful shutdown and expose cleanup metrics.
- MCP now has an extensible authorization hook, but no built-in Rbac adapter,
  token rotation, client compatibility matrix, or fuzzing yet; those remain
  follow-up work.
- Shared Redis/SeaORM `IdempotencyStore` implementations, persistent MFA
  challenge/key-rotation services, OIDC callback/live-provider coverage,
  streaming uploads, and OpenTelemetry remain open roadmap items.
