# Security Policy

Sefir aims to make the secure choice the default choice. No framework can
guarantee that an application is secure, and Sefir has not yet received an
independent security audit. This document explains how to report problems,
what is currently supported, and what the project does and does not promise.

## Reporting a vulnerability

**Do not open a public issue, discussion, or pull request for a suspected
vulnerability.**

Report it privately through a [GitHub Security Advisory][advisory] on the
`sefir-rs/sefir` repository. If private reporting is unavailable on the
published repository, contact the repository owner privately through GitHub
and ask for a secure channel before sharing details.

Please include:

- affected crate and version (or commit),
- a minimal reproduction or proof of concept,
- the impact you believe it has and the attack preconditions,
- any suggested fix or mitigation, if you have one.

Never include real credentials, production data, or third-party personal data
in a report.

### What to expect

| Step | Target |
|---|---|
| Initial acknowledgement | within 3 business days |
| Triage and severity assessment | within 10 business days |
| Fix or documented mitigation for confirmed critical/high issues | as soon as practical, prioritized over feature work |
| Coordinated disclosure | 90 days after the report by default, shortened or extended by mutual agreement |

Please give the maintainers a reasonable opportunity to release a fix before
publishing details. We will credit reporters in the advisory unless you prefer
to remain anonymous. There is currently no paid bug bounty.

## Supported versions

Sefir is pre-1.0. Only the latest published minor line receives security fixes
(for example, `0.3.x` while `0.3` is current). Older minor lines are not
maintained. Security fixes may include breaking changes where necessary to
protect users; such changes are called out in the advisory and changelog.

| Version | Supported |
|---|---|
| `0.3.x` (development, not yet published) | Current development line; best effort |
| `0.2.x` / `0.1.x` (experimental) | Local bootstrap only; no public release yet |
| `< 0.1` | No |

A formal support-window policy will be published with 1.0.

## Security model and current guarantees

The project is built in layers; see [the threat model](docs/security/threat-model.md)
for controls, status, and known gaps.

Currently implemented across the v0.1 core and the v0.2 security baseline
(local working tree, unreleased):

- **Memory safety:** all workspace crates forbid `unsafe` code
  (`#![forbid(unsafe_code)]`). HTTP parsing and async I/O come from Tokio,
  Hyper, Tower, and Axum rather than bespoke implementations.
- **Panic and error boundary:** `ApiError::internal_from` logs the real error
  and returns a generic message. Handler panics are caught and converted to a
  sanitized `500` Problem Details response. Internal error text, SQL, and paths
  never reach clients.
- **Security headers by default:** `sefir-security` adds CSP
  `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, a restrictive
  `Permissions-Policy`, and COOP/CORP `same-origin` to every response that
  passes through the middleware, including errors and caught panics. HSTS is
  available and emitted only for requests considered HTTPS
  (`assume_https(true)` behind a trusted TLS proxy).
- **Request limits:** request URI (8 KiB), header count (100), header value
  size (8 KiB), body size (2 MiB via Axum's body-limit layer, matching the
  `Json` extractor), and a 30-second handler timeout are enabled by default.
  Optional concurrency and per-peer rate limits return Problem Details with
  `Retry-After` and `X-RateLimit-*` headers. The default limiter is in-memory;
  the optional `redis` feature provides `RedisRateLimit` (atomic Lua fixed
  window shared across instances) and fails closed with `503
  rate_limit_unavailable` when the backend errors.
- **Host allowlist and CORS:** host allowlists are opt-in and exact-match.
  CORS is deny-by-default with explicit origin/method/header allowlists;
  wildcard origin with credentials and wildcard request headers are rejected at
  configuration time, and preflight failures return `403` Problem Details.
- **Trusted proxies:** forwarding headers are ignored unless the direct peer is
  inside `Security::trusted_proxies`. For trusted peers, RFC 7239 `Forwarded`
  is preferred when present (otherwise `X-Forwarded-For`); addresses are
  walked right to left skipping trusted hops, so client-prepended values cannot
  rotate rate-limit buckets. HSTS uses a single unambiguous `https` value from
  `Forwarded` (`proto`) or `X-Forwarded-Proto`, and conflicting values fail
  closed. Malformed chains fall back to the direct peer and can only make
  limits stricter. Handlers read the resolved address through the `ClientIp`
  extractor.
- **SSRF-safe outbound client (optional `client` feature):** `SafeHttpClient`
  allows HTTPS (and `http` only when explicitly enabled), checks port and host
  allowlists, resolves each hostname once and rejects the request if any answer
  is non-public, pins the verified address for the connection to prevent DNS
  rebinding, disables proxy environment settings and automatic redirects,
  re-validates every redirect hop, and enforces redirect-count, timeout, and
  response-size limits. Private/loopback/link-local/metadata, documentation,
  NAT64, 6to4, Teredo, and other special-use ranges are blocked by default.
- **Secrets:** `Secret<T>` redacts `Debug`, `Display`, and `Serialize` output,
  requires explicit `expose_secret()` for access, and zeroizes the inner value
  on drop via `zeroize`.
- **Production preflight:** `App::validate_production()` fails on an empty host
  allowlist, a disabled request timeout, disabled global rate limiting,
  disabled Content-Security-Policy or X-Content-Type-Options, disabled/zero
  HSTS, missing HTTPS detection (`assume_https(true)` or `trusted_proxies`),
  enabled interactive docs, unprotected MCP, local-development session cookies,
  non-`__Host-` session cookie names, JWT verification with `typ` disabled or
  clock-skew leeway above 300 seconds, or authentication enabled without an
  audit sink. This is a preflight, not a complete production audit; it does not
  inspect TLS termination, arbitrary application-specific config secrets, or edge
  protections.
- **Passwords (`sefir-auth`):** Argon2id v0x13 via the RustCrypto `argon2`
  crate; `PasswordHasher::new` rejects parameters below OWASP minimums (19 MiB,
  2 iterations, at least one lane, 32-byte output). Unique salts, embedded-param
  verification, `verify_or_dummy` for unknown-user timing equalization, and
  `needs_rehash` for transparent upgrades. `PasswordHasher::calibrated` /
  `calibrated_default` tune iterations upward (bounded by configured maximum)
  against a target hash duration on the current CPU with fixed memory, never
  going below OWASP minimums; the target is a CPU-time goal and must be
  re-measured for the production CPU class.
- **JWTs:** asymmetric algorithms only (RS/PS/ES/EdDSA); HMAC and `none` are
  rejected. Header `alg` must be allowlisted and equal the matching JWKS key's
  algorithm; a non-empty `kid` is required; embedded-key headers (`jwk`, `jku`,
  `x5u`, `x5c`) are rejected. `exp`, `iss`, `aud`, `sub`, `iat` are required
  with leeway; JWKS refresh is atomic and old keys remain until retired. Tests
  cover algorithm confusion, tampering, expiry, wrong issuer/audience/typ/kid,
  and rotation.
- **Sessions and CSRF:** opaque 32-byte session and CSRF tokens; only their
  SHA-256 hashes are stored. Production cookie defaults are
  `__Host-sefir_session`, `Secure`, `HttpOnly`, `Path=/`, `SameSite=Lax`, no
  `Domain`; insecure combinations are rejected. Idle (default 30 min) and
  absolute (default 12 h) expiry are enforced; expired sessions are deleted.
  Unsafe methods authenticated by a session require a matching `X-CSRF-Token`
  header (per-session synchronizer token, constant-time hash comparison);
  API-key and JWT authentication do not need CSRF. Logout and revocation are
  tested.
- **API keys:** `sfk_<hex id>_<secret>`; only the SHA-256 hash of the full key
  is stored, comparison is constant time, and keys support roles, scopes,
  optional expiry, and revocation. Raw keys are redacted from `Debug` output.
- **Authorization:** `AuthUser` (401 when unauthenticated) with explicit
  `require_role`, `require_any_role`, `require_scope`, `require_permission`
  over an explicit `Rbac` map, and `require_subject` for ownership checks.
  `OptionalAuthUser` still rejects presented-but-invalid credentials and CSRF
  failures. Invalid bearer tokens never fall back to a session cookie.
- **Refresh tokens:** opaque 32-byte tokens stored only as SHA-256 hashes in
  families. Each rotation atomically consumes the old token and inserts a new
  token in the same family; replaying a consumed token revokes the entire
  family and returns `401 session_expired` to the client (audited as
  `refresh_reuse_detected`). Concurrent rotations fail closed: one wins and the
  loser triggers family revocation. Expiry and per-token/family revocation are
  enforced. When configured with `RefreshTokenManager::with_sessions`,
  `issue_with_session`/`rotate_with_session` link each refresh record to its
  session: rotation revokes the previous linked session, and reuse revokes
  every session linked to the family in addition to the refresh tokens.
  `examples/secure-api` uses the linked API end-to-end. See ADR-0007 for the
  store atomicity contract.
- **Audit hooks:** `AuditSink` receives secret-free events
  (`authentication_succeeded`, `authentication_failed`, `csrf_failed`, plus
  application-emitted login/logout/refresh events) and `FileAuditSink`
  persists them as append-only JSON Lines with a per-record HMAC-SHA256 chain
  (key `Secret` >= 32 bytes, mode `0600`, existing files verified before
  append, fail-closed on write failure, `sync_data` per record, independent
  `verify_file` report with tail anchor). Tail truncation needs external
  anchoring and the sink assumes one writing process per file; no key rotation
  yet. Events carry action,
  outcome, timestamp, optional subject/method, and a stable reason code; no
  field exists for passwords, tokens, cookies, or authorization headers. Tests
  assert serialized audit output never contains session, CSRF, refresh, or API
  key material. `MemoryAuditSink` is for tests/demos; production should provide
  a durable, tamper-resistant sink.
- **OIDC Authorization Code + PKCE (optional `oidc` feature):** discovery,
  JWKS, and token requests use `SafeHttpClient` (SSRF-controlled). The
  configured issuer must exactly match the discovery document; endpoints must
  be HTTPS unless the explicit test-only insecure flag is set; provider must
  advertise PKCE `S256`. `begin_login` generates state, nonce, and a PKCE
  verifier and returns a redacted transaction; `complete_login` checks state
  in constant time and transaction expiry before token exchange, sends the PKCE
  verifier and optional client secret via form POST, and verifies the ID Token
  (asymmetric algorithm allowlist, matching kid, issuer, audience contains
  client_id, exp/nbf/iat, nonce constant-time match, azp rules, non-empty sub,
  at_hash for RS/PS/ES). Unknown `kid` triggers one atomic JWKS refresh retry.
  Tokens/transaction Debug output is redacted. See ADR-0008.
- **MFA helpers:** RFC 6238 TOTP enrollment/verification via `totp-rs`
  (SHA-1/256/512, 6–8 digits, configurable step, skew capped at 2), returning
  the matched step so callers enforce one-time use via `last_used_step`;
  enrollment output redacts secret/URL/recovery codes in `Debug`; 96-bit
  recovery codes stored as SHA-256 hashes with constant-time lookup and index
  return for single-use removal; `generate_totp` for enrollment checks and
  tests; `MfaChallengeManager` issues single-use challenge tokens (only
  SHA-256 hashes stored, 5-minute default TTL, 100,000-challenge bound, fails
  closed when full) and consumes them atomically before factor verification.
  Invalid secret/config never panics. `TotpSecretCipher` seals TOTP secrets at
  rest with XChaCha20-Poly1305 using a fresh 24-byte nonce and subject-bound
  associated data (`v1:` base64url format); keys are generated or loaded from
  base64, exported only as `Secret<String>`, redacted from Debug, and zeroized.
  Tampered, wrong-key, wrong-subject, and malformed values return errors
  without secret material.
- **MFA login ceremony (`examples/secure-api`):** authenticated
  `POST /auth/mfa/enroll` returns secret, `otpauth://` URL, and 10 recovery
  codes once; subsequent `POST /auth/login` returns a challenge with no
  session cookie; `POST /auth/mfa/verify` accepts a TOTP or recovery code after
  atomically consuming the challenge, rejects replayed TOTP steps and reused
  recovery codes, enforces the per-account limiter, and records
  `mfa_enrolled`/`mfa_challenge_issued`/`mfa_verified`/`mfa_failed` audit
  events. End-to-end test covers the full flow and secret-free audit output.
- **Per-account login limiter:** `LoginLimiter` hashes normalized account
  identifiers with SHA-256 before storage, locks an account after repeated
  failures (default 5 failures/15 min → 15 min lockout), isolates accounts,
  clears on successful login, and bounds memory at 100,000 accounts (fails
  closed when full rather than evicting active lockouts). Applied to
  `examples/secure-api` `/auth/login` with `429 login_throttled` and audit
  events; tests cover lockout, expiry, isolation, normalization, and unknown
  usernames.
- **Admin panel template (`examples/secure-api` `/admin`):** embedded React +
  Vite bundle served with a strict self-only CSP (`script-src 'self'`,
  `frame-ancestors 'none'`, no `unsafe-inline`), `no-store` HTML, immutable
  hashed assets, `nosniff`, and Problem Details `404` for missing assets. All
  admin APIs require `AuthUser::require_role("admin")`; list responses omit
  token/key/CSRF hashes; raw API keys are returned once at creation; admin
  mutations emit `session_revoked`, `refresh_family_revoked`,
  `api_key_created`, and `api_key_revoked` audit events with public target ids.
  The frontend keeps the session in the `HttpOnly` cookie, sends
  `X-CSRF-Token`, stores the CSRF token only in memory/`sessionStorage`, and
  discards the refresh token. Browser smoke script covers the dialog/audit/
  theme/mobile/logout flows.
- **Recent re-authentication:** `RecentAuth` tracks per-session freshness
  windows (5 minutes in `secure-api`) keyed by public session id, bounded at
  100,000 entries with fail-closed capacity and a redacted `Debug`. The example
  verifies the current password under the login limiter (`/auth/reauthenticate`)
  and, when MFA is enrolled, a single-use TOTP/recovery challenge
  (`/auth/reauthenticate/mfa`) before marking the session. Sensitive admin and
  MFA-enrollment mutations return `403 reauthentication_required` without a
  fresh session (JWT/API keys get `403 reauth_session_required`); success and
  failure emit `reauthenticated`/`reauthentication_failed` audit events with
  public session target. Admin SPA `ReauthProvider` prompts and retries the
  original mutation; nested dialog inert handling is reference-counted.
  Entries are process-local and cleared on logout; multi-instance deployments
  need shared storage.
- **MCP endpoint (`mcp` feature, opt-in via `App::mcp`):** read-only
  JSON-RPC 2.0 Model Context Protocol over `POST` exposing registered route
  metadata, schemas, OpenAPI document, and Sefir conventions to AI coding
  assistants. Never executes handlers, reads application state, or returns
  secrets; hidden routes are excluded from `list_routes` by default (the
  `sefir://routes` resource and `include_hidden` reveal them). Responses are
  `Cache-Control: no-store`; invalid JSON returns HTTP 400 JSON-RPC parse
  error. `App::validate_production()` flags the endpoint unless
  `McpConfig::allow_in_production(true)` is set behind explicit external
  access control; optional `McpConfig::bearer_token(...)` requires a static
  `Authorization: Bearer` token (constant-time comparison, secret redacted in
  `Debug`, zeroized on drop) and returns `401` with `WWW-Authenticate: Bearer`
  otherwise; body/URI/timeout/rate-limit/header middleware still applies.
- **Secure API example:** `examples/secure-api` combines login, session cookie,
  CSRF enforcement, refresh rotation with reuse detection, RBAC, ownership
  checks, audit log access, and the security middleware; its end-to-end tests
  cover cross-user access, CSRF failures, family revocation, logout, and audit
  redaction. It is explicitly a local demo (in-memory, non-Secure cookie,
  public demo passwords).
- **Input validation and errors:** JSON, query, and path extraction failures
  return `application/problem+json`; content-type and size failures map to
  `415` and `413`. Derived validation limits string/collection lengths and
  numeric ranges with stable error codes.
- **Correlation IDs:** client-supplied `x-request-id` headers are stripped and
  replaced with a fresh UUID, so callers cannot spoof correlation IDs or inject
  content into request logs through that header.
- **Opt-in documentation surface:** `/docs` exists only when `.docs(...)` is
  called. Unknown routes and methods return Problem Details.
- **Dependency hygiene:** CI runs `cargo audit`, `cargo deny`, and secret
  scanning; dependencies are locked for CI.
- **No hidden crypto:** the project does not implement authentication or
  cryptography yet. When those modules arrive they will use established crates
  (for example Argon2id via the `argon2` crate and TLS via `rustls`), never
  custom cryptographic primitives.

## Known limitations (pre-1.0)

These are not hypothetical; do not treat a current Sefir application as
internet-facing hardened software:

- Authentication is available through `AuthUser`/`OptionalAuthUser` extractors;
  the route-level `security = "bearer"` option still adds only declarative
  OpenAPI metadata. Handlers that do not extract a principal are not
  authenticated or authorized automatically.
- OIDC support is an optional client library (`oidc` feature), not a ready-made
  login/callback app: applications must handle provider `error` query
  parameters, store the login transaction securely between redirect and
  callback, delete it after use, and create their own app session after
  `complete_login`. Provider refresh tokens and back-channel logout are not
  handled. `at_hash` is not defined by OIDC Core for EdDSA and is therefore not
  checked for EdDSA ID tokens. Mock-provider tests cover the flow; live-provider
  interoperability (RSA/EC keys, unusual metadata, clock skew) and discovery
  failure matrices are not yet exhaustively tested. `allow_insecure_http(true)`
  and `SafeHttpClient::allow_private_networks(true)` are for local tests only.
- MFA/TOTP, recovery-code helpers, and the single-use challenge manager are
  provided, and `examples/secure-api` demonstrates the complete password →
  MFA challenge → TOTP/recovery → session ceremony. There is no built-in
  framework login endpoint; the flow lives in example handlers. The example
  seals TOTP secrets with `TotpSecretCipher` using an ephemeral per-process
  key; sensitive admin mutations and MFA enrollment require recent
  re-authentication in the example. `SecretKeyProvider`/`InMemoryKeyProvider`/`FileSecretKeyProvider`
  and `VersionedTotpCipher` support versioned `v2:` ciphertexts, legacy `v1:`
  reads with key version 1, `reencrypt` migration, and atomic reload of a
  mounted key-ring JSON; cloud KMS SDK providers and atomic multi-record
  re-encryption remain application responsibilities. `MfaFactorService` stores
  only sealed secrets/recovery hashes and makes TOTP-step/recovery consumption
  atomic through `MfaFactorStore` (memory/PostgreSQL); cloud KMS and built-in
  HTTP MFA endpoints remain application modules. Real applications must persist/load keys from a
  secret manager or KMS and own atomic consumption of recovery codes and
  `last_used_step` in their store.
  `MfaChallengeManager` remains in-memory and process-local; multi-instance
  deployments can use `MfaChallengeService` with `RedisMfaChallengeStore`
  (`redis-auth`) or `PostgresMfaChallengeStore` (`postgres-auth`), which hash
  tokens, enforce expiry/capacity, and consume atomically (Redis GET/DEL;
  PostgreSQL `DELETE ... RETURNING`). MFA is opt-in per enrolled user; the
  example does not force enrollment.
- `LoginLimiter` is in-memory, process-local, and identifies accounts by a
  SHA-256 hash of the supplied normalized account name rather than storing
  raw names. It intentionally does not reveal whether an account exists. An
  attacker can lock a known account for the lockout window (account-lockout
  denial of service); tune window/lockout or add risk-based challenges as
  needed. Shared implementations are `RedisLoginLimiter` (`redis-auth`,
  Lua + Redis time) and `PostgresLoginLimiter` (`postgres-auth`, hashed keys,
  DB clock, per-account advisory lock); `examples/production` and the
  `production` template use Redis when `REDIS_URL` is set and PostgreSQL
  otherwise, and `examples/secure-api` supports `REDIS_URL`/`app_with_redis` for
  shared sessions, refresh tokens, API keys, throttle, MFA challenges, and
  recent-auth windows (TOTP factors/todos remain demo in-memory).
- The optional MCP endpoint is read-only route/schema metadata and never
  enforces handler authorization. `McpRbacAuthorizer` (facade feature
  `mcp` + `auth`, the default `auth` feature) provides built-in API-key/JWT/
  session authentication through `AuthService` plus explicit per-tool,
  per-resource, per-prompt `Rbac`/scope permissions (`mcp:access`,
  `mcp:tool:<name>`, `mcp:resource:<uri>`, `mcp:routes:hidden`, etc.) and emits
  `mcp_access_allowed`/`mcp_access_denied` audit events when an audit sink is
  attached; cookie-authenticated MCP POSTs require `X-CSRF-Token`. Hidden route
  metadata is denied by default (`McpConfig::allow_hidden_routes(false)`):
  `include_hidden=true` returns a tool error, hidden lookups appear missing,
  and `sefir://routes` filters hidden routes. Setting
  `allow_hidden_routes(true)` should be paired with a distinct
  `mcp:routes:hidden` permission or custom policy. An optional shared static
  bearer token (`McpConfig::bearer_token`) remains available with constant-time
  comparison but has no per-user identity, expiry, or automatic rotation; rotate
  it by redeploying. Without an authorizer or static token, anyone who can
  reach `/mcp` sees non-hidden route metadata. Keep it local or protect it at
  the edge/network layer, and leave it disabled in production unless
  `allow_in_production(true)` is intentional. Desktop MCP client
  interoperability is documented in `docs/mcp-client-compatibility.md`; only
  the HTTP-level handshake is covered by CI.
- `rust-mcp-server` is an optional third-party developer tool configured in
  the root and example `.mcp.json` files, not part of the Sefir runtime. It
  can run cargo/rustc/rustup commands (including dependency, toolchain, and
  file-changing tools) with the local user's privileges; connect it only to
  trusted MCP clients and restrict tools with `--disable-tool` when needed.
  Its optional `http` feature serves localhost without TLS or authentication.
- The admin panel is a demo/reference template: accounts and stores are
  in-memory and demo passwords are public. Admin API keys/session revocation/
  MFA enrollment and user CRUD (`POST`/`PATCH`/`DELETE /admin/users` plus the
  Users page dialogs) require recent re-authentication, have bounded
  pagination, and self/last-admin guards; the UI supports English and Turkish
  (`LocaleToggle`, persisted locale, locale-aware date formatting) but user
  data remains demo-only in-memory persistence. `sessionStorage` is readable by XSS just like any
  SPA CSRF token; the strict CSP and React escaping reduce that risk, and the
  token alone cannot authenticate without the `HttpOnly` session cookie. Do
  not deploy the demo panel as a production admin console.
- The default in-memory session/refresh/API-key stores are lost on restart
  and are not shared across processes; use the optional Redis or PostgreSQL
  stores for multi-instance deployments. Session revocation on refresh reuse
  and rotation only covers sessions linked through the linked API
  (`issue_with_session`/`rotate_with_session` or the example login/refresh
  handlers); sessions created independently of `RefreshTokenManager` are not
  tracked. A custom `RefreshTokenStore` must implement `family_session_ids`
  and a custom `SessionStore` must implement `delete_by_id` for linked
  revocation to work. Optional `redis-store`/`redis-auth` features provide
  `RedisSessionStore`, `RedisRefreshTokenStore`, and `RedisApiKeyStore` with
  hashed records, atomic Lua mutations (`touch`, consume, revoke/family wipe),
  duplicate-hash rejection, HSETNX API-key inserts, prefix-scoped keys, and
  ConnectionManager; multi-key scripts assume one Redis primary/shared slot,
  records have no per-record TTL (run cleanup for expired records), and Redis
  TLS/auth hardening is an operator responsibility. Optional
  `sea-orm-store`/`postgres-auth` features (the old `sqlx-store` feature name
  remains a compatibility alias) provide `PostgresSessionStore`,
  `PostgresRefreshTokenStore`, and `PostgresApiKeyStore` executing through
  `sefir-data`'s SeaORM connection, with embedded `sefir_*` schema
  (`ensure_auth_schema`/`AUTH_SCHEMA_SQL`), bound SeaORM `Value` parameters,
  `ON CONFLICT` duplicate rejection, conditional-update consume/revoke
  atomicity, and only hashes/ids/JSON lists/timestamps stored; schema migration
  and expired-row cleanup remain operator responsibilities, and only
  PostgreSQL is currently supported. `examples/production` wires these stores,
  a durable `FileAuditSink` (key required in production), and a scheduled
  cleanup task; `examples/secure-api` and the default example/admin setup
  remain in-memory for self-contained tests.
  `purge_expired[_at]` methods remove expired sessions/refresh tokens/API keys
  in Redis and PostgreSQL (applications must schedule them). Async
  `RecentAuthStore`/`LoginThrottle`/`MfaChallengeStore` traits have Redis and
  PostgreSQL implementations (`RedisRecentAuth`, `RedisLoginLimiter`,
  `RedisMfaChallengeStore`; `PostgresRecentAuth`, `PostgresLoginLimiter`,
  `PostgresMfaChallengeStore`) with hashed keys, DB/Redis-time lockouts,
  reset-on-expiry/success, atomic challenge consumption, capacity bounds, and
  expiry purge. `ensure_auth_schema` uses a transaction advisory lock so
  concurrent starts do not race catalog creation; the production cleanup task
  purges expired Postgres recent-auth/throttle/MFA rows. `examples/secure-api`
  uses shared Redis stores when `REDIS_URL` is set and in-memory stores
  otherwise; admin TOTP factors/todos remain process-local demo data. `FileAuditSink` is a durable tamper-evident single-file
  sink (one writer process per file; tail anchor externally for truncation
  detection; rotate by starting a new file/key); `MemoryAuditSink` is for
  tests/demos, and no batched/remote audit collector ships yet.
- CSRF protection uses a per-session synchronizer token returned once in the
  session-creation response, not a double-submit cookie. Clients must keep it
  out of persistent web storage where possible and send it in `X-CSRF-Token`
  on unsafe methods. XSS can still act as the user, as with any browser
  session. Only session authentication requires CSRF; API keys and JWTs do not.
- Password hashing defaults meet OWASP minimums but are not automatically
  calibrated to your hardware; tune parameters upward toward a 250–500 ms hash
  time. Password policy, breached-password checks, account lockout beyond rate
  limiting, and MFA are application responsibilities or future work.
- The CSRF token check applies when a handler uses an auth extractor (including
  `OptionalAuthUser`); routes that do not authenticate do not get CSRF checks.
  Session cookie lookup is performed against the configured store per
  authenticated request (sliding idle timeout causes a store write).
- Trusted-proxy support covers RFC 7239 `Forwarded` and `X-Forwarded-For` /
  single-value `X-Forwarded-Proto` only; other `X-Forwarded-*` headers are not
  parsed. Handlers extracting `ConnectInfo<SocketAddr>` still see the proxy
  peer address; use `ClientIp` for the derived address. Misconfigured proxies
  that do not append/sanitize forwarding headers can weaken these guarantees,
  so only controlled proxies may be listed. The Redis rate limiter requires a
  reachable, authenticated (via URL/ACL) Redis instance and has an opt-in live Redis integration test run in CI.
- Multipart uploads have two bounded extractors: `Multipart` keeps fields in
  memory (`MultipartLimits` defaults: 32 parts, 128-byte field names, 255-byte
  filenames, 64 KiB text, 8 MiB file, 16 MiB total); `SpooledMultipart` streams
  file parts to `0600` temporary files under configurable storage with the same
  defaults and removes them on drop unless persisted. The raw body is still
  capped by the body-limit layer (2 MiB default or route `body_limit`).
  `sanitize_file_name`, `detect_file_kind`, and `validate_upload_content` help
  reject path-like names and MIME/magic mismatches (`422`), but malware
  scanning, final storage path authorization, crash-time temp cleanup, and
  content policy remain application/operator responsibilities. Request
  decompression is intentionally unsupported: non-identity `Content-Encoding`
  (including compressed uploads) is rejected with `415
  unsupported_content_encoding`, removing decompression-bomb exposure. The
  preflight covers `DebugSettings` (echo internal errors, log request bodies,
  expose database errors, allow insecure transport), readiness-detail exposure,
  and non-HTTPS OTLP endpoints; use `redact_config_json` for diagnostics and
  verify application-specific config manually. Default in-memory auth stores
  are dev-only; `examples/production` uses PostgreSQL auth stores, durable file
  audit, and scheduled cleanup, while `examples/secure-api` uses in-memory
  stores unless `REDIS_URL` is set for shared Redis stores. OpenTelemetry
  (`otel` feature) exports OTLP/HTTP JSON metrics and spans to the configured
  collector (no built-in exporter auth headers/mTLS; use a local collector
  sidecar). Custom metric series are capped at 10,000 with a dropped counter;
  label values are truncated to 256 chars. Never log authorization headers,
  cookies, tokens, request bodies, or config secrets; span attributes contain
  only HTTP method/status.
- `SafeHttpClient` is optional (`client` feature), supports only `get` and
  `post_json`, and does not yet pool connections or support custom headers.
  `allow_private_networks(true)` and `allow_http(true)` disable core SSRF
  protections and must be treated as security-sensitive configuration.
- `Secret<T>` protects formatting, serialization, and drop-time wiping, but
  equality is ordinary `PartialEq` (not constant-time), and `expose_secret()`
  returns the plain value by design. Clones create additional copies that are
  zeroized when each clone is dropped; the OS or allocator may have copied
  values before that.
- No built-in TLS termination. Terminate TLS at a properly configured reverse
  proxy and use `assume_https(true)` for HSTS.
- The interactive docs page loads the Scalar bundle from jsDelivr. It is
  opt-in, and exposing it can leak your API surface. Self-hosted docs guidance
  is planned.
- Email validation is a structural ASCII check, not deliverability or full
  RFC 5322 validation.
- `Validate` and `Schema` derives do not yet support generic or recursive DTOs
  or `#[serde(flatten)]`.
- Fuzz harnesses and the timed nightly workflow exist; sustained recorded
  fuzz evidence, ZAP baseline automation, and an independent audit are still
  pending.

## Supply chain and release security

- Dependency versions are pinned by `Cargo.lock` for applications and CI;
  `cargo deny` enforces the license and source policy, and `cargo audit` checks
  the RustSec advisory database.
- GitHub Actions are pinned to full commit SHAs and run with least privilege.
- Before 1.0, releases will use crates.io trusted publishing (OIDC), signed
  tags, and published SBOMs; v0.1 release tooling is still being finalized.
- New dependencies require justification in review, including maintenance
  status, license, and whether the standard library or an existing dependency
  can do the job.

## Scope

In scope: code in `crates/`, macro-generated code, examples that are presented
as deployment templates, and the documented security claims.

Out of scope for this policy: vulnerabilities in third-party dependencies with
no exploitable path through Sefir (report those upstream), applications built
with Sefir, and the construction of deliberately vulnerable test fixtures.

[advisory]: https://github.com/sefir-rs/sefir/security/advisories/new
