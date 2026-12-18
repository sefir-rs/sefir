# Roadmap

Sefir ships in small, gated releases. The detailed engineering plan lives with
the maintainers; this file is the public summary. Dates are deliberately absent:
a phase ends when its gate is met, not when a calendar says so.

> Detailed baseline and remediation plan from the 2026-12-18 Rust MCP review:
> [docs/plans/2026-12-18-framework-rust-mcp-plan.md](docs/plans/2026-12-18-framework-rust-mcp-plan.md).

## v0.1 — Typed core (current, experimental)

**Goal:** make the core developer experience real and prove it end to end.

- [x] Workspace, licenses, ADRs, threat model, governance, security policy, CI.
- [x] Route attribute macros and explicit `routes![...]` registration.
- [x] Problem-Details-returning `Json`, `Path`, `Query`, `State`, and
      `Validated` extractors.
- [x] `Validate` and `Schema` derives from one set of `#[validate(...)]` rules.
- [x] Automatic OpenAPI 3.1 and opt-in Scalar docs page.
- [x] Read-only MCP endpoint (`mcp` feature, `App::mcp(McpConfig::new())`):
      JSON-RPC 2.0 over `POST` with `initialize`/`ping`, tools
      `list_routes`/`get_route`/`get_openapi`/`framework_info`, resources
      `sefir://routes`/`sefir://openapi`/`sefir://framework`, prompt
      `sefir_route_guide`, hidden-route filtering, custom path/instructions,
      production preflight warning, and integration tests; enabled in
      `examples/secure-api` at `/mcp` for AI coding assistants.
- [x] MCP endpoint optional static bearer-token protection
      (`McpConfig::bearer_token`, constant-time check, `401` +
      `WWW-Authenticate: Bearer`, secret redaction) and tests.
- [x] MCP per-user/RBAC auth integration: `McpRbacAuthorizer` authenticates
      API keys/JWTs/sessions through `AuthService::authenticate_headers` and
      enforces `mcp:access` plus per-tool/resource/prompt `Rbac`/scope
      permissions with `mcp_access_allowed`/`mcp_access_denied` audit events;
      `McpOperation` exposes parsed targets to custom and built-in authorizers;
      hidden route metadata is denied by default unless
      `allow_hidden_routes(true)` and `mcp:routes:hidden` (ADR-0023).
- [x] MCP HTTP boundary evidence: deep-JSON/body-limit `413`/rate-limit `429`
      tests, Problem Details for oversized MCP bodies,
      `fuzz/fuzz_targets/mcp_json.rs` in the nightly matrix, Streamable HTTP
      handshake conformance test, and
      [`docs/mcp-client-compatibility.md`](docs/mcp-client-compatibility.md).
- [ ] Live compatibility matrix runs against interactive third-party desktop/
      GUI MCP clients (external client runtimes not available in CI; the
      HTTP-level conformance flow and per-client guidance are documented).
- [x] Request IDs, tracing layer, graceful shutdown, in-memory test client.
- [x] `examples/hello` and `examples/todo` with end-to-end tests.
- [x] Compile-fail tests for route/validation macros (`trybuild`), passing on
      stable and MSRV 1.89.
- [x] Feature flags: `openapi` (default) and `docs` (default). Without
      `openapi`, `sefir-openapi` is not compiled and DTOs need no `Schema`
      derive in route handlers.
- [x] Fuzz target sources for email validation, JSON validation, and route
      parameter metadata (`fuzz/`).
- [x] Release checklist and in-memory router benchmark baseline
      (`docs/benchmarks/v0.1-in-memory.md`).
- [x] `cargo publish --dry-run` for `sefir-core` and `sefir-macros`, including
      license files in the packages.

**Still to close before calling v0.1 complete:**

- [x] Run the fuzz targets under `cargo fuzz` and wire a timed nightly job.
      Nightly workflow `.github/workflows/fuzz.yml` is wired; local 10-second
      runs completed with no crashes (`email` ~1.1M runs, `validation` ~385k
      runs, `route_paths` ~183k runs).
- [ ] Dry-run `sefir-openapi` and `sefir` after lower crates are published (or
      against a temporary registry); register the GitHub organization and
      domain before the first real publish.

## v0.2 — Security baseline and HTTP hardening (in progress)

- [x] `sefir-security` middleware wired into `App::new()`.
- [x] Security headers (CSP `frame-ancestors 'none'`, nosniff, frame denial,
      referrer policy, permissions policy, COOP/CORP) and optional HSTS gated on
      HTTPS detection (`assume_https(true)` behind a TLS terminator).
- [x] Explicit-allowlist CORS; wildcard+credentials and wildcard request
      headers are rejected at startup; preflight handled before handlers.
- [x] URI, header-count, header-value, and body limits (2 MiB default), 30 s
      request timeout, and optional concurrency cap.
- [x] In-memory per-peer fixed-window rate limiting with `Retry-After` and
      `X-RateLimit-*` headers; bounded key table; forwarding headers ignored.
- [x] Host allowlist (exact match, including optional port).
- [x] Panic catching and normalized sanitized `500` Problem Details.
- [x] `cargo-deny` and dependency policy gates in local checks and CI.
- [x] Trusted-proxy CIDR allowlist: right-to-left `X-Forwarded-For` client
      resolution (spoof-resistant against client-prepended entries) and
      single-value `X-Forwarded-Proto` for HSTS, with malformed chains falling
      back to the direct peer. Covered by spoofing tests.
- [x] `SafeHttpClient` behind optional `client` feature: HTTPS-only default,
      host/port allowlists, public-address-only classification (IPv4/IPv6
      special-use and metadata ranges), DNS pinning against rebinding, manual
      redirect re-validation, no proxies, bounded time/size/redirects, typed
      errors. Covered by local-server integration tests.
- [x] `Secret<T>`: redacted `Debug`/`Display`/`Serialize`, explicit
      `expose_secret()`, zeroize-on-drop via `zeroize`.
- [x] Production preflight: `App::validate_production()` refuses an empty host
      allowlist, disabled request timeout, missing global rate limit, disabled
      CSP/nosniff/HSTS (or zero max-age), missing HTTPS detection
      (`assume_https` or `trusted_proxies`), or enabled docs.
- [x] Production preflight config/debug checks (ADR-0028): `DebugSettings`
      flags, exposed readiness details, non-HTTPS OTLP endpoints, plus
      `redact_config_json` recursive config-dump redaction; auth checks
      (local-dev session cookies, JWT `typ`/leeway, audit sink) remain included.
- [x] CSRF protection for cookie-authenticated unsafe methods (per-session
      synchronizer token enforced by the auth extractor).
- [x] RFC 7239 `Forwarded` parser (preferred over `X-Forwarded-For`/`-Proto`
      when trusted) and a first-class `ClientIp` extractor for handlers.
- [x] Per-route JSON body limits: `body_limit = <bytes>` route option
      overrides the global limit higher or lower (tested both directions).
- [x] Redis/shared rate-limit storage via the `RateLimiter` trait and
      `RedisRateLimit` (`redis` feature, atomic Lua fixed window, fail-closed
      on backend errors); unit-tested decision logic plus an opt-in live
      Redis integration test wired into CI.
- [x] Bounded multipart/form-data uploads: `Multipart` extractor with
      `MultipartLimits` state override (defaults: 32 fields, 128-byte names,
      255-byte filenames, 64 KiB text parts, 8 MiB file parts, 16 MiB total),
      streaming chunk reads into bounded memory, Problem Details 400/413/415/
      422 mapping, metadata-only Debug, OpenAPI `multipart/form-data` schema,
      `TestRequest::multipart`, and integration tests (ADR-0014).
- [x] Disk-spooled upload processing (ADR-0027): `SpooledMultipart`/
      `SpooledMultipartConfig`/`SpooledFile` stream file parts to temp files
      with cleanup/persist, limits, OpenAPI metadata, `validate_upload_content`/
      `detect_file_kind`/`sanitize_file_name`, compressed `Content-Encoding`
      rejected with `415`, and a `multipart` fuzz target.
- [x] Fail-closed production preflight additions: auth session/JWT/audit
      checks, `DebugSettings` ban list, readiness-detail exposure and non-HTTPS
      OTLP endpoint checks, and `redact_config_json` diagnostics redaction
      (application-specific config secrets still need manual review).
- [x] Example showing the full security policy (`examples/production` and the
      `production` project template).
- [ ] Threat-model v2, ZAP baseline, and recorded nightly fuzz runs.

**Gate:** HTTP-boundary, CORS/CSRF, limit, SSRF, and redaction attack suites
pass; no unaccepted ZAP findings; a week of clean nightly fuzzing.

## v0.3 — `sefir-auth` (core landed, hardening in progress)

- [x] Argon2id password hashing (OWASP-minimum parameters enforced by
      `PasswordHasher::new`, unique salts, embedded-param verification,
      `verify_or_dummy` timing equalization for unknown users, `needs_rehash`).
- [x] JWT/JWKS: asymmetric algorithms only (RS/PS/ES/EdDSA), pinned algorithm
      allowlist, required `kid`/`typ`, `exp`/`nbf`/`iat`/`iss`/`aud`/`sub`
      validation with leeway, rejection of embedded-key headers, duplicate kid
      and invalid key use, atomic JWKS refresh for rotation. `JwtIssuer` fills
      claims, JTI, roles, scopes.
- [x] Opaque sessions: hashed 32-byte tokens, `__Host-` secure cookie defaults
      (insecure combinations rejected), sliding idle + absolute expiry,
      revocation, constant-time per-session CSRF synchronizer token required
      on unsafe methods; `X-CSRF-Token` checked inside the auth extractor.
- [x] API keys: `sfk_<id>_<secret>` format, SHA-256 hash at rest, constant-time
      verification, roles/scopes, optional expiry, revocation; raw keys
      redacted in debug output.
- [x] `AuthService`, `AuthUser`, `OptionalAuthUser` extractors; explicit
      `Rbac`, `require_role`/`require_any_role`/`require_scope`/
      `require_permission`/`require_subject`; bearer tokens authoritative over
      cookies; end-to-end session/CSRF/JWT/API-key/RBAC/ownership tests.
- [x] Argon2id parameter calibration at startup: `Argon2Calibration`,
      `PasswordHasher::calibrated`, and `calibrated_default` measure real
      hashes for iterations 2..=`max_iterations` at fixed memory until the
      target duration is reached, never going below OWASP minimums; settings
      are validated and an unreachable target stops at the configured bound.
- [x] Rotating refresh tokens: hashed opaque tokens in families, atomic
      consume on rotation, reuse detection revoking the whole family,
      fail-closed concurrent-rotation handling, expiry and family revocation.
- [x] Audit-event hooks: `AuditSink`, secret-free `AuditEvent`, automatic
      auth success/failure/CSRF events, `MemoryAuditSink`/`NoopAuditSink`, and
      redaction tests.
- [x] `examples/secure-api`: login, session cookie, CSRF, refresh rotation +
      reuse detection, RBAC, ownership checks, admin-only audit log, security
      middleware, curl walkthrough, and end-to-end tests.
- [x] OpenID Connect Authorization Code + PKCE (S256) client behind optional
      `oidc` feature: discovery, issuer match, `SafeHttpClient` for
      discovery/JWKS/form-POST token endpoint, state/transaction expiry/nonce/
      azp/at_hash validation, asymmetric ID-token verification with array
      audience support, single JWKS-refresh retry on unknown `kid`, mock
      provider tests. Application login/callback routes remain app code.
- [x] OIDC callback helpers and fixture matrix (ADR-0026):
      `parse_oidc_callback`, `OidcTransactionStore`/
      `MemoryOidcTransactionStore`, single-use `complete_callback` consuming
      transactions on success/provider errors; RSA/EC/EdDSA provider fixtures,
      discovery/JWKS failure cases, clock-skew leeway tests, ignored live
      provider discovery smoke test.
- [ ] Live interactive OIDC provider login evidence and provider refresh-token/
      back-channel logout (explicitly application-owned/out of scope for 0.x
      per ADR-0026; requires external test IdP credentials).
- [x] MFA primitives: RFC 6238 TOTP enrollment/verification (replay-step
      tracking, skew cap, redacted output) and 96-bit one-time recovery codes
      with constant-time hash lookup (unit-tested against RFC 6238 vectors).
- [x] Per-account login throttling/lockout (`LoginLimiter`, hashed keys,
      bounded table, fail-closed capacity), integrated into `secure-api` login
      with `429 login_throttled` and audit events.
- [x] Admin panel template: embedded React 19 + Vite + Tailwind v4 +
      shadcn-style (Radix/Lucide) console at `/admin` with login/MFA steps,
      overview, users, sessions, refresh families, API keys, and filterable
      audit log; light/dark responsive layout, strict self-only CSP, hash
      routes, browser smoke script, and backend admin APIs with RBAC,
      one-time raw keys, and audited admin actions.
- [x] Recent re-authentication for sensitive actions: `RecentAuth` tracker,
      password + optional single-use MFA challenge endpoints, 5-minute window
      enforced on admin mutations and MFA enrollment (`403
      reauthentication_required` / `reauth_session_required`), audit events,
      and admin SPA confirm-dialog retry flow (ADR-0015).
- [x] Shared-state prerequisites for production admin: Redis/PostgreSQL
      recent-auth storage, DB-backed session listing (`SessionStore::list`),
      durable auth/audit/idempotency stores, and scheduled cleanup in the
      production example/template (ADRs 0018/0022/0024).
- [x] Admin user backend (ADR-0030): recent-admin-gated user CRUD with
      validation/self/last-admin guards, session/MFA cleanup, audit events, and
      bounded pagination on user/session/family/key/audit listing APIs.
- [x] Admin SPA user CRUD controls wired to recent-auth-gated create/update/
      delete endpoints (dialogs, role selection, delete confirmation, rebuilt
      committed bundle).
- [x] Admin SPA localization: English/Turkish `I18nProvider`/`useI18n`,
      `LocaleToggle` in login/layout, persisted locale, locale-aware date and
      relative-time formatting; translated shell, login/MFA, overview, users,
      sessions, refresh families, API keys, audit, dialogs, toasts, and errors.
- [ ] Full production admin SPA: persistent user/audit/UI integration and a
      durable production admin deployment template (ADR-0030); the current
      bilingual panel still uses in-memory demo stores.
- [x] MFA login ceremony in `examples/secure-api`: authenticated TOTP
      enrollment (secret, `otpauth://` URL, recovery codes returned once),
      password step issues a single-use hashed challenge with no session
      cookie, `/auth/mfa/verify` accepts TOTP or recovery codes with replay
      prevention, consumes the challenge before verification, and integrates
      throttle and audit events.
- [x] Encrypted TOTP secret storage helper: `TotpSecretCipher`
      (XChaCha20-Poly1305, random 24-byte nonce, subject-bound AAD, versioned
      format, redacted/zeroized keys, tamper/wrong-key/wrong-subject tests),
      wired into `examples/secure-api` MFA enrollment/verification.
- [x] Durable, tamper-evident audit sink: `FileAuditSink` append-only JSONL
      with HMAC-SHA256 chain, sequence and previous-HMAC binding, fail-closed
      open/verification and write health, 0600 creation, `Secret` key,
      independent `verify_file` tail anchor, docs/tests (ADR-0016).
- [x] Redis-backed session, refresh-token, and API-key stores
      (`sefir-auth` feature `redis-store`, facade `redis-auth`):
      `RedisSessionStore`, `RedisRefreshTokenStore`, `RedisApiKeyStore` with
      hashed records, atomic Lua mutations, duplicate rejection, prefix
      config, ConnectionManager, and live Redis integration test.
- [x] PostgreSQL/SeaORM-backed session, refresh-token, and API-key stores
      (`sefir-auth` feature `sea-orm-store`, facade `postgres-auth`):
      `PostgresSessionStore`, `PostgresRefreshTokenStore`,
      `PostgresApiKeyStore`, embedded schema/`ensure_auth_schema`, bound SeaORM
      statements, conditional-update atomicity, and live PostgreSQL integration
      test (ADR-0018, ADR-0020). The `sqlx-store` feature name remains a
      compatibility alias.
- [x] Production hardening slice (ADR-0021): `/readyz` detail redaction;
      `DatabaseConfig` pool/logging settings; PostgreSQL advisory-locked
      single-transaction migrations; idempotency entry/byte budgets; durable
      PostgreSQL auth stores, `FileAuditSink`, and scheduled cleanup in the
      production example/template; MCP `McpAuthorizer` hook; fallible `try_*`
      config builders; all-features/MSRV/mdBook/machete/duplicate CI gates.
- [x] SeaORM data layer (ADR-0020): `sefir-data` `Database` wraps SeaORM
      `DatabaseConnection` (`connection()`, `Deref`, `ping`, `begin`, `close`),
      SQL migrations run in SeaORM transactions with checksum tracking, `Tx`
      wraps `DatabaseTransaction`, `sea_orm` is re-exported by the facade and
      prelude, and auth stores/examples/templates execute DB work through
      SeaORM statements, connections, and transactions; no direct SQLx
      dependency remains in workspace crates.
- [x] Auth-store cleanup and shared-state backends: `purge_expired[_at]` for
      Redis/PostgreSQL session, refresh-token, and API-key stores; async
      `RecentAuthStore` and `LoginThrottle` traits with `RecentAuth`/
      `LoginLimiter` adapters plus `RedisRecentAuth` and `RedisLoginLimiter`
      (Lua/Redis TIME lockout, hashed account keys, TTL), live Redis and
      PostgreSQL tests (ADR-0019).
- [x] Shared auth state helpers and wiring (ADR-0024): async
      `MfaChallengeStore`/`MfaChallengeService` with memory, Redis, and
      PostgreSQL stores; `PostgresRecentAuth` and `PostgresLoginLimiter`;
      Redis/PostgreSQL auth schema hardened with startup advisory lock;
      `examples/secure-api` supports `REDIS_URL`/`app_with_redis` shared
      sessions/refresh/API keys/throttle/challenges/recent-auth;
      `examples/production` and the `production` template use shared login
      throttle and recent-auth with cleanup.
- [x] Versioned key lifecycle helpers (ADR-0025): `SecretKeyProvider` /
      `InMemoryKeyProvider`, `VersionedTotpCipher` with `v2:` versioned
      ciphertexts + legacy `v1:` read compatibility + `reencrypt` migration,
      and `FileAuditSink::rotate_key` atomic re-signing with temp-file/fsync/
      rename; batched/remote audit forwarding design documented (no collector
      integration yet).
- [x] Framework MFA helpers beyond the example: `MfaFactorService`/
      `MfaFactorStore` (memory + PostgreSQL), sealed-secret/recovery atomicity,
      and `TotpSecretProtector`, wired into `examples/secure-api` (ADR-0030).
- [x] Batched/remote audit forwarding implementation: `BatchedAuditSink`,
      `AuditBatchWorker`, optional `audit-forward` `HttpAuditForwarder`, and
      durable `SpoolingAuditForwarder` with bounded `0600` spool/replay
      (ADR-0030).
- [x] Mounted-key/secret-manager integration seam: `FileSecretKeyProvider`
      validates/reloads versioned key-ring JSON atomically for Vault Agent,
      Kubernetes secrets, or SOPS sidecars (ADR-0030).
- [ ] Deliberately application-owned / external integrations: built-in HTTP
      TOTP login/enrollment endpoints tied to an application user/session
      schema, managed cloud KMS SDK providers (external credentials), and
      scheduled cleanup in `minimal`/`rest` templates (they have no auth
      stores); the durable production example/template cleanup is complete.
- [x] Shared idempotency stores: `PostgresIdempotencyStore` (conditional-upsert
      reservation, guarded completion, in-flight-only release, expiry purge)
      and `RedisIdempotencyStore` behind `redis-data` (single-key Lua scripts,
      hashed keys, millisecond TTL, size limits), with live integration tests
      (ADR-0022).
- [x] Session/refresh linkage: `RefreshTokenManager::with_sessions`,
      `issue_with_session`/`rotate_with_session`, linked session ids on refresh
      records, previous-session revocation on rotation, and revocation of every
      linked session in the family on refresh-token reuse; wired into
      `examples/secure-api` with end-to-end assertions.

**Gate:** full auth attack matrix (algorithm confusion, `alg:none`, forged
`kid`, stale tokens, audience mismatch, session fixation, CSRF, IDOR, refresh
reuse, credential stuffing) passes; mutation testing threshold on critical
modules. Current tests already cover much of the JWT/CSRF/RBAC matrix; the
unchecked items above remain prerequisites to closing this gate.

## v0.4 — Data and production operations

- [x] `sefir-data`: SeaORM-backed `Database`/`Tx` over PostgreSQL (SeaORM
      1.1.x pinned for MSRV 1.89; `sea_orm` re-exported), SQL migration runner,
      cursor pagination, idempotency-key middleware with pluggable store, and
      ETag/`If-Match`/`If-None-Match` preconditions. PostgreSQL auth stores,
      `examples/production`, and the `production` CLI template use SeaORM
      statements through the same connection/transaction layer (ADR-0020).
- [x] `sefir-observe`: Prometheus metrics, structured logs, and
      readiness/liveness endpoints.
- [x] OpenTelemetry metrics/tracing export (ADR-0028): optional `otel` feature
      with OTLP/HTTP JSON `/v1/metrics` and `/v1/traces` exporter, W3C
      `traceparent` propagation/response headers, bounded span buffer,
      10,000-series metric cardinality cap, and mock-collector tests.
- [x] `examples/production` with PostgreSQL, optional Redis rate limiter, and
      Docker Compose (plus matching `production` CLI template).

**Gate:** PostgreSQL pool/migration/transaction integration tests run against a
service database; Redis integration tests under concurrency/load, graceful shutdown and
connection-leak tests, and idempotency/pagination race tests remain. Additional
SeaORM backend features (MySQL/SQLite) and SeaORM 2.x are deferred; SeaORM
1.1.x is currently pinned for MSRV 1.89 compatibility.

## v0.5 — Developer tools and documentation

- [x] CLI: `new`, `dev`, `routes`, `openapi`, `doctor`, `keygen` (`sefir-cli`).
- [x] Project templates: `minimal`, `rest`, and `production` (Postgres +
      session auth + security/observe/Redis).
- [x] mdBook guide scaffold in `docs/book/`.
- [x] Security cookbook (`docs/book/src/cookbook.md`), FastAPI/Axum migration
      guide (`docs/book/src/migration.md`), CI mdBook build, and compiled
      mdBook code-block tests (including cookbook/migration).

**Gate:** a new user can go from README to a running documented API in under
five minutes on a clean machine or container (CLI + templates are in place;
clean-machine verification and tested docs remain).

## v1.0 — Stability

- [ ] Public API freeze, naming and consistency audit, `cargo-semver-checks`
      baseline (needs published/versioned baseline; external).
- [ ] Independent security review (if resourced; otherwise the release is
      clearly labelled as unaudited; external).
- [x] Load/soak script, methodology, and ignored soak smoke test
      (`docs/benchmarks/load-soak-methodology.md`, ADR-0029); long-running
      recorded soak/fuzz evidence remains a release gate.
- [x] Release automation hooks: CycloneDX SBOM generator + release workflow,
      ZAP baseline workflow, scoped mutation workflow (ADR-0029). Signed
      tags/trusted publishing execution and support-window policy remain
      external release gates (crates.io OIDC/domain/credentials).

**Gate:** no open critical/high security findings; complete evidence for all
security controls; no unresolved API breakage; release dry-run succeeds.

## After 1.0

Semester-paced minor releases with predictable deprecation windows, security
backports for the latest two minor lines, community RFCs, and optional official
modules (jobs, advanced cache, webhooks, extended MFA) without destabilizing
the core.
