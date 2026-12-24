# Changelog

All notable changes to Sefir are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
While Sefir is in `0.x`, minor releases may contain breaking changes.

## [Unreleased]

### Added

- `sefir-commerce` crate: exact multi-currency `Money` and ISO 4217 `Currency`,
  tax-inclusive and exclusive pricing in basis points, catalog and stock with
  reservations that cannot oversell, carts, checkout with price snapshots,
  expiring reservations, an order state machine, a `PaymentProvider` trait with
  signed replay-resistant webhooks and refund flagging, a mock provider,
  keyset-paginated customer and admin routes with OpenAPI (`install`), and a
  PostgreSQL schema that is safe to apply while serving traffic (ADR-0031).
- `sefir-fieldservice` crate for companies that send technicians to customers:
  work orders with an eleven-transition state machine, versioned quotes,
  double-booking-proof dispatch with ranked suggestions, role-aware views
  (technicians never see prices), invoices and payments on top of
  `sefir-commerce`, reviews, warranty claims with unbilled follow-up visits, and
  technician location privacy: per-job permission or a global block, sharing
  only while travelling to an allowed job, automatic expiry, deletion of stored
  positions, and `presence` shown in every list regardless (ADR-0032).
- `examples/fieldservice`: a runnable service company with accounts, sessions
  with CSRF, and technician account creation, plus a guide chapter.
- `examples/shop`: a runnable shop with registration, sessions with CSRF, and the
  commerce routes, plus a guide chapter.
- Per-crate `README.md` files and `readme` metadata for every published crate.
- GitHub issue forms (bug report, feature request), a pull request template, and
  `CODEOWNERS` for security-sensitive paths.
- `clippy::unwrap_used` and `clippy::expect_used` workspace lints (tests exempt),
  CodeQL, dependency review, and a `cargo-hack --each-feature` CI job.

### Changed

- `sefir-cli` project templates store their manifests as `Cargo.toml.tpl` so the
  files are included in the crates.io package.
- Quick start and contributor docs describe the published crates and the current
  test commands.

## [0.1.0] - 2026-12-19

### Added

- `sefir-security` crate, applied by default through `App::new()`:
  security headers (CSP `frame-ancestors 'none'`, nosniff, frame denial,
  referrer policy, permissions policy, COOP/CORP), URI/header limits, a
  configurable body limit (default 2 MiB), a 30-second request timeout, and
  URI/header count/size rejections as Problem Details.
- Explicit-allowlist CORS through `Security::cors(Cors)`: deny-by-default
  origins, method/header allowlists, credential support, preflight handling,
  `Vary` headers, and startup panics for wildcard+credentials or wildcard
  request headers.
- Optional host allowlist, concurrency cap (default none; excess requests are
  rejected immediately), and bounded in-memory per-peer rate limiting with
  `Retry-After` and
  `X-RateLimit-*` headers. Rate limits use `ConnectInfo<SocketAddr>` only;
  forwarding headers are ignored.
- Optional HSTS that is emitted only for requests considered HTTPS
  (`assume_https(true)` behind a trusted TLS terminator).
- Handler panic catching: panics become sanitized `500` Problem Details
  responses with security headers and request IDs.
- `TestClient::options(...)` and `TestRequest::peer_addr(...)` for preflight
  and per-peer rate-limit tests; the real server now serves with
  `ConnectInfo<SocketAddr>`.
- Feature flags `openapi` and `docs`, `trybuild` compile-fail tests, fuzz
  targets in `fuzz/`, Criterion benchmark baseline, release checklist, and
  license files inside each crate package.
- Trusted-proxy support in `sefir-security`: `Security::trusted_proxies`
  accepts CIDR ranges. Forwarded headers are ignored from untrusted peers;
  `X-Forwarded-For` is walked right to left skipping trusted hops, and
  single-value `X-Forwarded-Proto: https` enables HSTS only from a trusted
  peer. Malformed chains fall back to the direct peer.
- `SafeHttpClient` (feature `client`): SSRF-resistant outbound HTTP client with
  HTTPS-only default, host/port allowlists, public-address-only DNS validation,
  address pinning against rebinding, manually re-validated redirects, no proxy
  environment settings, timeouts, and response-size limits. Exposes `get`,
  `post_json`, `SafeResponse`, `SafeHttpError`, and `is_public_ip`.
- `Secret<T>` in `sefir-core`: redacts `Debug`, `Display`, and `Serialize`,
  exposes the value only through `expose_secret()`, supports `Deserialize`, and
  zeroizes on drop.
- `Security::production_issues`, `App::production_issues`,
  `App::validate_production`, and `ProductionConfigError`: initial fail-closed
  preflight for empty host allowlists, disabled timeouts, and enabled interactive
  docs.
- Per-route request body limits: `#[post("/upload", body_limit = 65536)]`
  overrides the global `Security::max_body_bytes` limit for that route (higher
  or lower), enforced by an Axum body-limit layer on the method router.
- New `sefir-auth` crate and `sefir` feature `auth` (enabled by default):
  - `PasswordHasher`: Argon2id (OWASP-minimum parameters enforced), unique
    salts, `verify_password`, `verify_or_dummy` for unknown-user timing
    equalization, and `needs_rehash`.
  - `JwtConfig`, `JwtIssuer`, `JwtIssuerConfig`, `JwtVerifier`, `TokenClaims`:
    asymmetric-only algorithms (RS/PS/ES/EdDSA), pinned allowlist, required
    `kid`/`typ`, `exp`/`nbf`/`iat`/`iss`/`aud`/`sub` validation with leeway,
    rejection of embedded-key headers, atomic JWKS refresh and key rotation,
    typed errors that never leak tokens.
  - `SessionConfig`, `SessionManager`, `SessionStore`, `MemorySessionStore`,
    `SessionRecord`, `IssuedSession`: opaque hashed session tokens, hardened
    `__Host-` cookie defaults, sliding idle and absolute expiry, revocation,
    and a per-session CSRF synchronizer token checked on unsafe methods.
  - `ApiKeyManager`, `ApiKeyStore`, `MemoryApiKeyStore`, `ApiKeyRecord`,
    `IssuedApiKey`: hashed `sfk_<id>_<secret>` keys with roles, scopes, optional
    expiry, revocation, and redacted debug output.
  - `AuthService`, `AuthUser`, `OptionalAuthUser`, `AuthContext`, `AuthMethod`,
    `Rbac`, `CSRF_HEADER`: extractor-based authentication, bearer-over-cookie
    precedence, role/scope/permission/ownership helpers, and CSRF enforcement
    for session-authenticated unsafe methods.
  - `App::auth(service)`, `TestRequest::bearer(...)`, and end-to-end tests for
    login failure uniformity, sessions, CSRF, JWT, API keys, RBAC, ownership,
    logout, and optional authentication.
- Refresh tokens in `sefir-auth`: `RefreshTokenManager`, `RefreshConfig`,
  `RefreshRotation`, `RefreshTokenStore`, `MemoryRefreshTokenStore`; hashed
  opaque tokens in families, atomic consume on rotation, whole-family
  revocation on reuse detection, fail-closed concurrent rotation, expiry and
  family revocation.
- Audit hooks in `sefir-auth`: `AuditSink`, `AuditEvent`, `AuditAction`,
  `AuditOutcome`, `MemoryAuditSink`, `NoopAuditSink`; `AuthService::with_audit_sink`
  emits secret-free authentication success/failure and CSRF events, and
  `AuthService::emit` lets login/logout/refresh handlers add events.
- `examples/secure-api`: in-memory demo API with login, sessions, CSRF,
  rotating refresh tokens + reuse detection, RBAC, ownership checks, audit log,
  rate limit, and end-to-end tests plus curl README.
- OIDC Authorization Code + PKCE client (`sefir-auth` feature `oidc`, facade
  feature `oidc`): `OidcClient`, `OidcClientBuilder`, `OidcAuthorization`,
  `OidcLoginTransaction`, `OidcIdentity`, `OidcError`, `IdTokenClaims`,
  `Audience`, `OidcProviderMetadata`. Discovery and issuer validation, PKCE
  S256, `SafeHttpClient`-based JWKS/token requests, state/expiry/nonce/azp/
  at_hash checks, array-audience ID tokens, JWKS-refresh retry on unknown kid,
  and a local mock-provider test suite.
- `SafeHttpClient::post_form` for `application/x-www-form-urlencoded` POST
  requests with the same SSRF, redirect, size, and timeout protections.
- MFA helpers in `sefir-auth`: `TotpConfig`, `TotpAlgorithm`, `TotpEnrollment`,
  `enroll_totp`, `verify_totp` (replay-step tracking, skew window), and
  `RecoveryCodes` / `find_recovery_code` (96-bit codes, normalized constant-time
  hash lookup); RFC 6238 SHA-1/SHA-256/SHA-512 vector tests and redaction tests.
- `LoginLimiter`, `LoginLimiterConfig`, `LoginDecision`: per-account failure
  lockout with SHA-256-hashed keys, bounded table, fail-closed capacity, and
  success clearing; wired into `examples/secure-api` login with tests for
  lockout, isolation, unknown-account parity, and audit events.
- `generate_totp`, `MfaChallengeConfig`, `MfaChallengeManager`,
  `IssuedMfaChallenge`, and `MfaChallenge`: single-use MFA challenge tokens
  stored as SHA-256 hashes with expiry, bounded capacity, atomic consume, and
  redacted Debug output; audit actions `mfa_enrolled`, `mfa_challenge_issued`,
  `mfa_verified`, and `mfa_failed`.
- `examples/secure-api` MFA ceremony: `POST /auth/mfa/enroll` (returns secret,
  `otpauth://` URL, and recovery codes once) and `POST /auth/mfa/verify`
  (TOTP or recovery code after consuming the challenge), plus login issuing a
  challenge without a cookie; end-to-end test covers enrollment, CSRF,
  single-use challenge, TOTP replay rejection, recovery-code normalization and
  reuse rejection, audit actions, and secret-free audit output.
- Argon2id calibration: `Argon2Calibration` (target duration, fixed memory,
  iteration bounds, parallelism) with `PasswordHasher::calibrated` and
  `calibrated_default`; validates settings, measures real hashes upward from
  minimum iterations, stops at the bound if the target is unreachable, and
  never returns parameters below OWASP minimums; unit tests cover invalid
  settings, minimum clamp, and bounded search.
- Expanded `Security::production_issues` / `App::validate_production`: now
  also refuses missing global rate limiting, disabled Content-Security-Policy
  or X-Content-Type-Options, disabled or zero-max-age HSTS, and missing HTTPS
  detection (`assume_https(true)` or `trusted_proxies`); `trusted_proxies`
  alone is accepted as HTTPS detection. Tests cover each failure and the
  hardened/behind-proxy passing configurations.
- MCP endpoint optional auth: `McpConfig::bearer_token(token)` (stored in
  `Secret`, redacted `Debug`) enforces `Authorization: Bearer` with
  constant-time comparison on every MCP request; failures return `401`
  Problem Details with `WWW-Authenticate: Bearer`; tests cover missing,
  malformed, wrong, and valid tokens plus notifications.
- Auth-store cleanup and shared state: `purge_expired[_at]` for
  `RedisSessionStore`/`RedisRefreshTokenStore`/`RedisApiKeyStore` and
  `PostgresSessionStore`/`PostgresRefreshTokenStore`/`PostgresApiKeyStore`;
  async `RecentAuthStore`/`LoginThrottle` traits implemented for in-memory
  helpers and new `RedisRecentAuth`/`RedisLoginLimiter` (Redis TTL recent-auth
  windows; Lua + Redis TIME lockout with hashed normalized accounts, TTL,
  expiry reset, success clearing); live Redis/PostgreSQL tests (ADR-0019).
- Development tooling: root `.mcp.json` and `examples/secure-api/.mcp.json`
  configure the optional third-party `rust-mcp-server` (stdio, workspace
  `--workspace .`) alongside Sefir's `/mcp` endpoint, with install and
  security guidance in README. The server exposes cargo/rustc/rustup tools and
  is not part of Sefir's runtime.
- Production hardening slice (ADR-0021):
  - `/readyz` now redacts check failure details by default (server-side logs
    only) with opt-in `ObserveConfig::expose_check_details(true)`.
  - `DatabaseConfig` exposes pool/timeout/SQL-logging settings; `Database::migrate`
    uses a PostgreSQL advisory lock and applies pending migrations in one
    transaction; concurrent migrator test added.
  - `IdempotencyConfig` adds entry (10k) and byte (64 MiB) budgets enforced by
    `MemoryIdempotencyStore`.
  - `examples/production` and the `production` template now use SeaORM
    PostgreSQL auth stores, `FileAuditSink` (requiring `SEFIR_AUDIT_KEY` in
    production), and scheduled expired-record cleanup.
  - `McpAuthorizer`/`McpConfig::authorizer` async authorizer hook for
    request-level MCP identity/RBAC checks; bearer-token tests retained.
  - Fallible config builders (`try_*`) added for security/observe/MCP builders
    with `ConfigError`; `Cors`/`RateLimit`/`Security`/`ObserveConfig`/`McpConfig`
    invalid-input tests added.
  - CI now runs all-features tests/clippy/rustdoc, MSRV all-features, mdBook
    build + Rust code-block tests, `cargo-machete`, duplicate dependency
    report, and generated production-template compile check; guide snippets are
    tested.
- Release/evidence automation (ADR-0029): `scripts/generate-sbom.py`
  (CycloneDX 1.5 from cargo metadata), `scripts/release-dry-run.sh`, manual/tag
  `release.yml` with SBOM artifact/attestation and fail-closed crates.io
  trusted-publishing gate, weekly/manual ZAP baseline workflow against
  `examples/secure-api`, weekly/manual scoped mutation workflow with
  `mutants.toml`, load/soak script + methodology, ignored secure-api soak
  smoke, and compiled mdBook security cookbook/migration chapters.
- Audit forwarding, MFA factors, key-ring files, and admin user backend
  (ADR-0030): bounded `BatchedAuditSink`/`AuditBatchConfig`/`AuditBatchWorker`
  with retry/overflow fallback and `AuditBatchReport`; optional
  `audit-forward` feature `HttpAuditForwarder` over `SafeHttpClient`.
  `MfaFactorRecord`/`MfaFactorStore` with `MemoryMfaFactorStore`,
  `PostgresMfaFactorStore` (`sefir_mfa_factors`), `MfaFactorService` and
  `TotpSecretProtector` (legacy + versioned ciphers) wired into
  `examples/secure-api`; `FileSecretKeyProvider` for mounted JSON key rings
  with atomic reload. Secure-api admin user CRUD (`POST`/`PATCH`/`DELETE
  /admin/users`) with recent-admin checks, role/self/last-admin guards,
  session/MFA cleanup, `user_created`/`user_updated`/`user_deleted` audit
  actions, and bounded list pagination; admin SPA Users page gains
  create/edit/delete dialogs with reauth confirm flow, and the panel now has
  English/Turkish localization (`I18nProvider`, `LocaleToggle`, locale-aware
  date/relative formatting, translated pages/dialogs/errors) with a committed
  rebuilt bundle. `SpoolingAuditForwarder` adds durable `0600` batch spooling
  with bounded capacity and ordered replay for collector outages.
- OpenTelemetry and preflight hardening (ADR-0028): optional `otel` feature
  adds `OtelConfig`/`OtelExporter` OTLP/HTTP JSON export for `/v1/metrics` and
  `/v1/traces`, `Metrics::otlp_json`, W3C `TraceContext`/`otel_trace_middleware`
  propagation and bounded `OtelTraceBuffer`; custom metric cardinality capped at
  10,000 series with label truncation and `sefir_metrics_custom_series_dropped_total`.
  `DebugSettings`, `ObserveConfig::production_issues`, and
  `App::production_issues` flag debug switches, exposed readiness details, and
  non-HTTPS OTLP endpoints; `redact_config_json` recursively redacts sensitive
  config keys.
- Disk-spooled uploads and decompression policy (ADR-0027): `SpooledMultipart`
  extractor with configurable `SpooledMultipartConfig` directory/limits,
  chunked temp-file streaming (`0600` on Unix), `SpooledFile` drop cleanup and
  `persist`, `read_prefix`, `safe_file_name`; `FileKind` magic detection,
  `detect_file_kind`, `sanitize_file_name`, and `validate_upload_content`
  helpers (422 unsupported content/MIME mismatch); `SpooledMultipart` route
  metadata in OpenAPI; non-identity `Content-Encoding` now rejected globally
  with `415 unsupported_content_encoding`; multipart fuzz target and upload
  integration tests.
- OIDC callback helpers and fixture matrix (ADR-0026): `parse_oidc_callback`
  (`OidcCallback::Success`/`ProviderError`), async `OidcTransactionStore` and
  bounded `MemoryOidcTransactionStore`, and single-use
  `OidcClient::complete_callback[_at]` consuming transactions before token
  exchange or on provider errors; RSA/EC provider fixture tests, discovery/JWKS
  error matrix, clock-skew leeway tests, callback/replay/expiry/capacity tests,
  and env-gated ignored live-provider smoke test. Provider refresh tokens and
  back-channel logout are explicitly out of scope in 0.x.
- Key provider and rotation support (ADR-0025): `SecretKeyProvider`,
  `VersionedKey`, and `InMemoryKeyProvider` (redacted versioned key ring);
  `VersionedTotpCipher` (`totp-secret` purpose) with `v2:<version>:<payload>`
  AAD bound to version+subject, legacy `v1:` read compatibility via key version
  1, `key_version`, and `reencrypt` returning `ReencryptedTotpSecret` for
  migration; `FileAuditSink::rotate_key` verifies the old chain, re-signs every
  record under a new HMAC key through a 0600 temp file + fsync + atomic rename,
  and leaves the original untouched on error. ADR-0025 documents KMS provider
  expectations and batched/remote audit forwarding design.
- Shared MFA challenges, recent-auth, and login-throttle state (ADR-0024):
  async `MfaChallengeStore`/`MfaChallengeService` with 100k-bounded
  `MemoryMfaChallengeStore`, atomic `RedisMfaChallengeStore` (sorted-set expiry
  index, Lua capacity/duplicate checks, GET/DEL), and
  `PostgresMfaChallengeStore` (`sefir_mfa_challenges`, advisory-lock capacity,
  `DELETE ... RETURNING`). `PostgresRecentAuth` and `PostgresLoginLimiter`
  (hashed keys, DB clock, per-account advisory lock, reset/clear/purge) join
  the Redis implementations. `ensure_auth_schema` now serializes concurrent
  startup with a transaction advisory lock and includes the new tables.
  `examples/secure-api` uses async trait stores and gains
  `app_with_redis`/`REDIS_URL` (sessions, refresh, API keys, throttle, MFA
  challenges, recent-auth shared in Redis); `examples/production` and the
  `production` template wire Redis-or-PostgreSQL login throttle/recent-auth,
  enforce `429 login_throttled`, clear recent-auth on logout, and purge the new
  Postgres tables. Live Redis/PostgreSQL and cross-instance secure-api tests
  were added.
- MCP authorization and HTTP-boundary hardening (ADR-0023):
  `McpAuthorizer::authorize` now receives `&McpOperation` (method, tool,
  resource, prompt, hidden/notification flags); new `McpRbacAuthorizer` built on
  `AuthService::authenticate_headers` supports API keys/JWTs/sessions with CSRF,
  requires `mcp:access` plus explicit per-tool/resource/prompt
  `Rbac`/scope permissions (overridable, with a configurable base and
  `mcp:routes:hidden`), and emits `mcp_access_allowed`/`mcp_access_denied` audit
  events. Hidden route metadata is denied by default
  (`McpConfig::allow_hidden_routes(false)`): `include_hidden`, hidden
  `get_route`, and `sefir://routes` only expose hidden routes when explicitly
  enabled. Oversized MCP bodies return `413 payload_too_large` Problem Details,
  deep JSON is parser-bounded, `/mcp` rate limiting is tested, a Streamable
  HTTP handshake conformance test was added, plus `mcp_json` fuzz target and
  `docs/mcp-client-compatibility.md`.
- Shared idempotency stores (ADR-0022): `PostgresIdempotencyStore` in
  `sefir-data` with conditional-upsert reservations, guarded completion,
  in-flight-only release, expiry TTL refresh, `purge_expired[_at]`, embedded
  schema (`IDEMPOTENCY_SCHEMA_SQL`/`ensure_idempotency_schema`) and migration
  `migrations-postgres/0002_idempotency.sql`; `RedisIdempotencyStore` behind
  `sefir-data` feature `redis` (facade `redis-data`) using single-key Lua
  scripts, SHA-256 key addressing, millisecond TTL refresh, and response-size
  limits. Both stores encode responses as bounded base64 JSON and have live
  Redis/PostgreSQL integration tests wired into CI's service job.
- SeaORM adoption (ADR-0020): `sefir-data::Database` now wraps SeaORM
  `DatabaseConnection` (`connection()`, `Deref`, `ping`, `begin`, `close`),
  migrations run in SeaORM transactions with checksum tracking, `Tx` wraps
  `DatabaseTransaction`, and `sea_orm` is re-exported through `sefir-data`,
  `sefir`, and the prelude. PostgreSQL auth stores, `examples/production`, and
  the `production` CLI template execute statements and transactions through
  SeaORM with bound `Value` parameters; `sefir-auth` feature renamed
  `sea-orm-store` with `sqlx-store` as a compatibility alias (ADR-0020).
- PostgreSQL/SeaORM-backed auth stores (`sefir-auth` feature `sea-orm-store`,
  facade `postgres-auth`; `sqlx-store` alias): `PostgresSessionStore`,
  `PostgresRefreshTokenStore`, `PostgresApiKeyStore` reusing `sefir-data`'s
  SeaORM connection, embedded `sefir_*` schema (`AUTH_SCHEMA_SQL`,
  `ensure_auth_schema`), bound SeaORM statements, duplicate rejection,
  conditional-update consume/revoke atomicity, and live PostgreSQL integration
  test (ADR-0018).
- Redis-backed auth stores (`sefir-auth` feature `redis-store`, facade
  `redis-auth`): `RedisSessionStore`, `RedisRefreshTokenStore`,
  `RedisApiKeyStore` with hashed-only records, atomic Lua touch/consume/
  revoke/family-session scripts without rewriting JSON arrays, duplicate
  rejection, HSETNX API keys, prefix config, ConnectionManager and live Redis
  integration test (ADR-0017).
- Durable audit sink: `FileAuditSink`/`AuditFileReport` in `sefir-auth`
  (append-only JSON Lines, HMAC-SHA256 chained records, verified reopen,
  constant-time MAC checks, fail-closed writes and health, 0600 creation,
  `Secret` keys, redacted Debug, independent `verify_file`, concurrent-write
  test; ADR-0016).
- Recent re-authentication: `RecentAuth` in `sefir-auth` (bounded per-session
  freshness windows, pruning, redacted Debug); `examples/secure-api`
  `/auth/reauthenticate` (password + optional single-use TOTP/recovery
  challenge) and 5-minute freshness checks on admin mutations and MFA
  enrollment with `403 reauthentication_required` /
  `reauth_session_required`; `reauthenticated` and `reauthentication_failed`
  audit events; admin SPA `ReauthProvider` confirm-and-retry dialog with nested
  dialog inert reference counting and `reauthentication_*` audit filters;
  backend and browser smoke tests (ADR-0015).
- Bounded multipart/form-data uploads (`Multipart`, `MultipartField`,
  `MultipartLimits` in `sefir-core`, re-exported from `sefir`/prelude):
  streaming chunk reads into bounded in-memory fields, default limits (32
  parts, 128-byte names, 255-byte filenames, 64 KiB text, 8 MiB file, 16 MiB
  total) overridable via `App::state(MultipartLimits)`, typed Problem Details
  (415 wrong/missing Content-Type, 400 malformed/missing boundary, 413 limit
  violations plus route `body_limit`, 422 invalid UTF-8), metadata-only
  `Debug`, automatic OpenAPI `multipart/form-data` request body, and
  `TestRequest::multipart`. Integration tests cover extraction, limits,
  OpenAPI, redaction, and error mapping (ADR-0014).
- Read-only MCP endpoint for AI coding assistants (`sefir` feature `mcp`,
  `McpConfig`, `App::mcp`): JSON-RPC 2.0 Streamable HTTP over `POST` with
  `initialize` protocol negotiation, `ping`, `tools/list`/`tools/call`
  (`list_routes`, `get_route`, `get_openapi`, `framework_info`),
  `resources/list`/`resources/read` (`sefir://routes`, `sefir://openapi`,
  `sefir://framework`), `prompts/list`/`prompts/get` (`sefir_route_guide`),
  no-store responses, hidden-route filtering, custom path/name/instructions,
  and a production preflight warning unless `allow_in_production(true)`.
  `examples/secure-api` mounts it at `/mcp` and exposes demo routes/OpenAPI to
  MCP clients; integration tests cover tools, resources, prompts, filters,
  protocol errors, custom config, and production issues (ADR-0013).
- `TotpSecretCipher` in `sefir-auth`: XChaCha20-Poly1305 authenticated
  encryption for TOTP secrets at rest with random 24-byte nonces, subject-bound
  AAD, versioned `v1:` encoding, base64url key import/export via
  `Secret<String>`, redacted `Debug`, zeroized key material, and tests for
  round-trip, nonce uniqueness, subject/key binding, tampering, malformed
  inputs, and key parsing. `examples/secure-api` now seals TOTP secrets at rest
  with an ephemeral process key and decrypts only during verification.
- Admin panel template embedded in `examples/secure-api` at `/admin`:
  React 19 + Vite + Tailwind CSS v4 + shadcn-style components on Radix Dialog
  with Lucide icons and the Sefir brand mark; login + MFA challenge screen,
  overview with security posture, users, sessions, refresh-token families,
  API keys (one-time raw key reveal + copy), and filterable audit log;
  responsive light/dark layout, sessionStorage CSRF token handling, strict
  self-only CSP on the app shell (non-modal Radix + custom overlay/inert/focus
  loop so no inline styles are needed), immutable-cached embedded assets.
- Admin APIs: `GET /admin/summary`, `GET /admin/users`, `GET /admin/sessions`,
  `DELETE /admin/sessions/{id}`, `GET /admin/refresh-families`,
  `POST /admin/refresh-families/{family_id}/revoke`, `GET /admin/audit`
  filters (`action`, `outcome`, `subject`, `limit`), `GET /admin/api-keys`,
  `POST /admin/api-keys`, `DELETE /admin/api-keys/{id}`; all admin-role-only
  and backed by new snapshot `list` methods on the session, refresh, and API
  key stores. `AuditEvent` gains optional public `target` and admin audit
  actions; `RefreshTokenManager::revoke_family` also revokes linked sessions.
- `secure-api` now registers `ApiKeyManager` with `AuthService` so issued API
  keys authenticate; end-to-end test covers admin RBAC, MFA state, key
  creation/use/revocation, session revocation, refresh-family revocation, and
  audit filtering; static asset test verifies CSP/cache headers and fallbacks.
- Sefir brand assets in `branding/`: hexagonal folded-ribbon "S" mark
  (orange/amber ribbon with cyan-teal highlight on deep ink), 512/256/128/64/32
  PNG exports for the `sefir-rs` GitHub organization, and a `sefir` /
  `RUST WEB FRAMEWORK` lockup SVG/PNG for the README and social preview;
  reused as the admin favicon/brand mark with matching orange/cyan theme
  tokens and ink sidebar.
- Session/refresh linkage: `RefreshTokenManager::with_sessions`,
  `issue_with_session[_at]`, `rotate_with_session[_at]`,
  `LinkedRefreshRotation`, `IssuedSessionTokens`, `session_id` on
  `RefreshTokenRecord`, `SessionStore::delete_by_id`,
  `RefreshTokenStore::family_session_ids`, and `SessionManager::revoke_by_id`.
  Rotation revokes the previous linked session; refresh reuse revokes every
  linked session in the family. `examples/secure-api` uses the linked API and
  tests verify pre-rotation cookies die and reuse kills the active session.
- ADR-0005 (trusted proxy model), ADR-0006 (SSRF-safe HTTP client),
  ADR-0007 (authentication model), ADR-0008 (OIDC Authorization Code + PKCE),
  ADR-0009 (MFA helpers and per-account login throttling), ADR-0010
  (Argon2id parameter calibration), ADR-0011 (embedded admin panel
  template), ADR-0012 (encrypted TOTP secret storage), ADR-0013 (read-only
  MCP endpoint), ADR-0014 (bounded multipart uploads), ADR-0015 (recent
  re-authentication), ADR-0016 (durable tamper-evident audit sink), and
  ADR-0017 (Redis-backed auth stores), ADR-0018 (PostgreSQL auth
  stores), ADR-0019 (auth-store cleanup and shared state), ADR-0020
  (SeaORM data layer and PostgreSQL auth stores), and ADR-0021 (production
  hardening slice).

- RFC 7239 `Forwarded` header parser in `sefir-security` (preferred over
  `X-Forwarded-For`/`X-Forwarded-Proto` when present from a trusted proxy; a
  single unambiguous `proto=https` enables HSTS; malformed values fail closed
  to the direct peer) and the first-class `ClientIp` extractor (also works as
  `Option<ClientIp>`) populated by the security middleware.
- Shared rate-limit backend abstraction: `RateLimiter`, `RateLimitDecision`,
  `RateLimitError`, `Security::rate_limiter(...)`, and optional `redis`
  feature with `RedisRateLimit` (atomic Lua fixed window, connection manager).
  Backend failures fail closed with `503 rate_limit_unavailable`.
- Production preflight checks for auth configuration in
  `AuthService::production_issues` and `App::production_issues`: insecure
  local-development session cookies, non-`__Host-` session cookie names, JWT
  verification with `typ` disabled or leeway over 300 seconds, and auth enabled
  without an audit sink.
- New workspace crate `sefir-data` (facade feature `data`): SeaORM-backed
  `Database` wrapping `DatabaseConnection` (PostgreSQL via SeaORM
  `sqlx-postgres`), async SQL migration runner, `Tx` per-request transaction
  extractor (commit explicit, rollback on drop), cursor pagination
  (`PageQuery`, `Cursor`, `Page<T>`), idempotency-key middleware
  (`Idempotency`, `MemoryIdempotencyStore`, pluggable `IdempotencyStore`), and
  `ETag`/`Preconditions` conditional request helpers (`with_etag`,
  `not_modified`, `412`/`428` errors). Facade `App::idempotency(...)` wires
  the middleware. SeaORM entity/query APIs are available through the re-exported
  `sea_orm` module.
- New workspace crate `sefir-observe` (facade feature `observe`): `Metrics`
  registry and request middleware exposing Prometheus text at `GET /metrics`
  with request counts, in-flight gauge, latency histogram, and custom
  counters/gauges; `HealthRegistry`/`HealthCheck` readiness checks and
  `GET /healthz` / `GET /readyz` via `App::observe(ObserveConfig::new())` with
  configurable or disableable paths.
- New workspace crate `sefir-cli` with the `sefir` binary: `new` for
  `minimal`, `rest`, and `production` templates (with `--sefir-path` for
  local development), `dev`, `routes` (source scanning, table or JSON),
  `openapi` (fetch and pretty-print from a running app), `doctor`, and
  `keygen` (hex or URL-safe base64).
- `examples/production` and the `production` template: PostgreSQL migrations,
  Argon2id login/logout/me with opaque sessions and CSRF, ownership-scoped
  items, security preflight, Prometheus metrics and health checks, optional
  Redis shared rate limiter, Dockerfile, and Docker Compose (PostgreSQL +
  Redis).
- mdBook guide scaffold in `docs/book/` covering routing, validation,
  security, auth, data, observability, CLI, and deployment.
- Nightly fuzz workflow `.github/workflows/fuzz.yml` running the `email`,
  `validation`, and `route_paths` targets on a schedule and uploading crash
  artifacts.
- Initial workspace: `sefir`, `sefir-core`, `sefir-macros`, and `sefir-openapi`.
- Route attribute macros (`#[get]`, `#[post]`, `#[put]`, `#[patch]`, `#[delete]`)
  with explicit `routes![...]` registration.
- Typed `State`, `Json`, `Path`, `Query`, and `Validated` extractors that return
  RFC 9457 Problem Details on rejection.
- Derive macros for runtime validation (`Validate`) and JSON Schema (`Schema`)
  from a single set of `#[validate(...)]` constraints.
- Automatic OpenAPI 3.1 document generation and Scalar-based documentation UI.
- Request ID propagation, tracing layer, graceful shutdown, and an in-memory
  test client.
- `examples/hello` and `examples/todo` with end-to-end tests.
- Project governance and security documents, ADRs, threat model, and CI.

### Changed

- `Security::rate_limit` now stores an `Arc<dyn RateLimiter>` internally;
  the in-memory `RateLimit` API is unchanged and implements `RateLimiter`.
- Facade feature set gains `data`, `observe`, and `redis`; the prelude
  re-exports the corresponding types (`Database`, `Tx`, `PageQuery`, `ETag`,
  `Preconditions`, `Idempotency`, `Metrics`, `ObserveConfig`, `HealthRegistry`,
  `ClientIp`, `RateLimiter`, and `RedisRateLimit` under `redis`).

- `App::into_router` now applies security, panic-catching, and body-limit
  layers in addition to request-ID and tracing layers. Default security
  headers are added to every response.
- Workspace MSRV is Rust 1.89 (verified in CI and locally), set by the resolved
  dependency floor.

### Fixed

- Route `status = ...` options now set the runtime success status for handlers
  that return `200 OK`; error responses and explicit non-200 statuses are left
  unchanged.
