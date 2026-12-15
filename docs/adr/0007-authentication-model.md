# ADR-0007: Authentication, sessions, CSRF, and authorization model

- **Status:** Accepted
- **Date:** 2026-12-16
- **Deciders:** Sefir maintainers

## Context

Sefir needs authentication primitives that are safe by default, work with the
extractor-based application model, and avoid the common failure modes of API
authentication: weak password hashing, JWT algorithm confusion, unverifiable
key ids, ambient cookie credentials without CSRF protection, clear-text API
keys, and authorization checks that are easy to forget. The first auth release
also needs to remain usable without a specific database.

## Decision

### 1. Passwords: `PasswordHasher`

- Argon2id v0x13 via the RustCrypto `argon2` crate; no custom password hashing.
- `PasswordHasher::new(params)` enforces OWASP-minimum parameters: at least
  19 MiB memory, 2 iterations, at least one lane, and 32-byte output. Default
  parameters meet those minimums; operators are told to tune upward for a
  250–500 ms hash time on their hardware.
- `hash_password` generates a unique salt through the crate's RNG and returns a
  PHC string. Verification uses the parameters embedded in the stored hash, so
  cost increases do not invalidate existing hashes.
- `verify_or_dummy(password, Option<&str>)` performs a dummy Argon2id
  verification when the account does not exist, returning `false`, so that
  timing does not trivially reveal account existence. Malformed stored hashes
  are logged and treated as failed verification.
- `needs_rehash` compares stored parameters with the current configuration so
  applications can upgrade hashes after a successful login.
- No password pepper or password-length policy is imposed by the type; callers
  own those policies and must document them.

### 2. JWTs: asymmetric only, pinned algorithms, JWKS with explicit `kid`

- `JwtVerifier` accepts only asymmetric algorithms: `RS256/384/512`,
  `PS256/384/512`, `ES256/384`, and `EdDSA`. `HS*` and `none` are rejected
  even if configured, preventing public-key-as-HMAC confusion.
- The token header `alg` must be in `JwtConfig::allowed_algorithms` and equal
  the algorithm recorded for the matching JWKS key. A non-empty `kid` is
  required; unknown `kid` values fail verification and never trigger network
  requests from the verifier.
- Headers carrying embedded keys or key URLs (`jwk`, `jku`, `x5u`, `x5c`) are
  rejected. Only the verifier's own JWKS is trusted.
- JWKS keys must have `kid`, `alg`, and, when `use` or `key_ops` are present,
  must be usable for signature verification. Duplicate `kid` entries and empty
  key sets are rejected. `refresh(jwks_json)` parses completely before
  atomically swapping keys, so a bad refresh leaves the previous set active.
  Rotation is an overlapping-window operation: publish new keys, refresh, and
  remove old keys only after tokens signed by them expire.
- Verification requires `exp`, `iss`, `aud`, `sub`, and `iat`; `exp`, `nbf`,
  and `iat` use the configured leeway (default 30 s); `iss` and `aud` must
  match exactly. `aud` is a single string (array audiences are rejected), and
  `typ` defaults to required `JWT` (case-insensitive).
- `JwtIssuer` only signs with asymmetric keys and fills standard claims, a
  random JTI, roles, and scopes. It does not fetch JWKS; applications fetch and
  validate JWKS with `SafeHttpClient` (or `reqwest` under their own policy) and
  call `refresh`.
- The verifier uses `jsonwebtoken` 12 with its pure-Rust `rust_crypto` backend
  and `use_pem`; no native crypto provider is required.

### 3. Sessions: opaque tokens, hashed at rest, sliding idle + absolute expiry

- `SessionManager` generates a 32-byte random session token (base64url) and a
  separate 32-byte CSRF token. Only SHA-256 hashes of both tokens are stored in
  `SessionRecord`; the store is keyed by the session-token hash.
- A `SessionStore` trait (async) allows database-backed stores; a
  `MemorySessionStore` is provided for tests and single-process apps.
- Default `SessionConfig`: cookie name `__Host-sefir_session`, `Secure`,
  `HttpOnly`, `Path=/`, `SameSite=Lax`, no `Domain`, 30-minute idle timeout,
  12-hour absolute timeout. Invalid combinations are rejected at construction:
  insecure `__Host-` cookies, `SameSite=None` without `Secure`, invalid names,
  zero timeouts, idle greater than absolute. `SessionConfig::for_local_development`
  is explicitly named and insecure.
- `authenticate_at` checks absolute and idle deadlines, deletes expired records,
  slides the idle deadline (capped at the absolute deadline), and updates
  last-seen. The cookie Max-Age equals the absolute timeout.
- CSRF uses a **per-session synchronizer token**, not a double-submit cookie:
  the raw CSRF token is returned once when a session is created and must be
  sent in the `X-CSRF-Token` header on unsafe methods (`POST`, `PUT`, `PATCH`,
  `DELETE`, and anything other than `GET`, `HEAD`, `OPTIONS`). The verifier
  compares the SHA-256 of the presented token with the stored hash in constant
  time. The token is never placed in a readable cookie.
- `SessionManager::clear_cookie_header` emits a Max-Age=0 removal cookie with
  the same attributes.

### 4. API keys: public id + hashed secret, scoped, expiring, revocable

- Raw key format: `sfk_<24 lowercase hex id>_<43-char base64url secret>`.
  `ApiKeyManager::issue` stores only the SHA-256 hash of the full key and
  returns the raw key once. `verify` parses the id, looks up the record,
  compares hashes in constant time, and rejects expired keys (deleting expired
  records when encountered). `revoke` deletes by id.
- Roles and scopes are stored on the record; API keys can carry an expiry.
- Token parsing is strict: malformed ids, wrong secret length, extra parts, and
  oversized strings are rejected without revealing which check failed.

### 5. Request integration: `AuthService`, `AuthUser`, `OptionalAuthUser`

- `AuthService` aggregates zero or more of: sessions, JWT verifier, API key
  manager. Register it with `App::auth(service)` (state key `AuthService`).
- Credential precedence: an `Authorization: Bearer ...` header is
  authoritative; if present but invalid it yields `401` and never falls back to
  a cookie. Tokens beginning with `sfk_` are API keys; other tokens are JWTs.
  Without an Authorization header, the session cookie is used.
- `AuthUser` requires authentication (`401 unauthorized` when absent) and
  exposes explicit authorization helpers: `require_role`, `require_any_role`,
  `require_scope`, `require_permission(&Rbac, perm)`, and `require_subject` for
  ownership comparisons. Failures return generic `403 forbidden` (or
  `403 insufficient_scope`) and never disclose whether a protected resource
  exists to unauthorized callers beyond the handler's own behavior.
- `OptionalAuthUser` returns `None` for missing credentials, but still returns
  `401`/`403` for presented-but-invalid credentials and for session CSRF
  failures on unsafe methods.
- `Rbac` is an explicit role-to-permission map with exact, case-sensitive
  matching and no wildcard/superuser magic. ABAC/ownership checks remain in
  handler code using `require_subject` or custom logic.
- Session authentication on unsafe methods enforces CSRF inside the
  authentication step, so every extractor (`AuthUser`, `OptionalAuthUser`) is
  protected without per-handler boilerplate. API-key and JWT authentication do
  not require CSRF because they are not ambient cookie credentials.

## Alternatives considered

- **Double-submit CSRF cookie.** Simpler for some SPAs but vulnerable to
  cookie-tossing from sibling domains unless carefully signed; a per-session
  synchronizer token stored only as a hash is simpler to reason about and
  avoids putting any CSRF material in a readable cookie.
- **JWT sessions in cookies.** Avoids server-side session storage but cannot be
  revoked immediately and makes CSRF/rotation harder; opaque sessions with a
  swappable store are the default.
- **HS256 with a shared secret.** Easy to configure, but invites weak secrets
  and algorithm-confusion mistakes; asymmetric JWKS-only verification is the
  default and the only supported verifier mode.
- **Automatic JWKS fetching inside the verifier.** Convenient, but couples a
  security-critical network call to token parsing. Callers refresh explicitly
  using a client with its own SSRF policy.

## Refresh-token rotation and audit hooks (extension)

- `RefreshTokenManager` issues opaque 32-byte refresh tokens stored only as
  SHA-256 hashes in families. Rotation inserts the replacement first, then
  atomically consumes the old token through `RefreshTokenStore::consume`
  (compare-and-set). If the old token is already consumed (replay) or loses a
  concurrent rotation race, the whole family is revoked and `ReuseDetected` is
  returned. Expiry and per-token/family revocation return `Invalid`.
- Session linkage (extension): `RefreshTokenManager::with_sessions` and the
  `issue_with_session`/`rotate_with_session` methods store each refresh
  record's `session_id`. Rotation revokes the previous linked session and
  creates a new one; reuse revokes every linked session returned by
  `RefreshTokenStore::family_session_ids` through
  `SessionStore::delete_by_id`. Stores implementing the traits must support
  these methods; sessions created independently of the manager are not linked.
- `AuditSink` receives secret-free `AuditEvent` values. `AuthService` emits
  auth success/failure and CSRF events automatically; login/logout/refresh
  handlers emit their own events via `AuthService::emit` or the sink. Events
  have no field for credentials and tests assert serialized output contains no
  session, CSRF, refresh, or API-key material. `MemoryAuditSink` is for tests
  and demos only.
- `examples/secure-api` wires these pieces together as an in-memory local demo
  with an end-to-end test suite.

## Consequences

- The current release implements authentication, sessions, CSRF, JWT/JWKS,
  API keys, rotating refresh tokens with reuse detection and linked-session
  revocation, audit hooks, and basic RBAC, plus a local `secure-api` example.
  OIDC, MFA, and per-account login throttling are documented in ADR-0008 and
  ADR-0009. Durable DB/Redis stores and automatic Argon2 calibration remain
  roadmap items and must not be claimed as present.
- The CSRF token is returned in the login response body and must be kept out of
  persistent web storage by clients where possible; XSS remains able to act as
  the user, as with any browser session design.
- `SessionManager` touches the store on every session-authenticated request;
  DB-backed stores should batch/optimize this as needed.
- JWT verification is CPU-local and fast; JWKS refresh cadence and retry on
  unknown `kid` are application policies.
- `MemorySessionStore` and `MemoryApiKeyStore` are not persistent or shared;
  production deployments must provide durable stores.
