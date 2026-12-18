# Sefir Threat Model (v0.3 development)

- **Version:** 1.19 (v0.3 auth core, refresh rotation + linked-session revocation, audit hooks + durable HMAC-chained file sink, Redis- and PostgreSQL-backed session/refresh/API-key stores with cleanup, shared Redis recent-auth/login-throttle backends, SeaORM data layer and PostgreSQL auth stores, OIDC PKCE client, MFA helpers + challenge manager + encrypted TOTP secret storage + `secure-api` ceremony, per-account login limiter, Argon2 calibration, expanded production preflight, embedded admin panel template + admin APIs, read-only MCP endpoint with optional bearer token, bounded multipart uploads, recent re-authentication for sensitive actions)
- **Last updated:** 2026-12-18
- **Owner:** Sefir maintainers
- **Review trigger:** every release, and any change to extractors, validation,
  middleware, authentication, documentation routes, or dependencies.

This document describes what Sefir protects, where trust boundaries sit, which
controls exist today, and which are still missing. A control marked **Planned**
is not present in v0.1 and must not be relied upon.

## 1. Scope and assumptions

In scope: the `sefir`, `sefir-core`, `sefir-macros`, and `sefir-openapi`
crates, the generated handler and derive code, and the example applications as
demonstrations.

Assumed deployment: an application built with Sefir runs behind a TLS-
terminating reverse proxy or load balancer listed in
`Security::trusted_proxies`. Sefir has no TLS listener of its own; the trusted
proxy sets a single `X-Forwarded-Proto: https` (or the app sets
`assume_https(true)` when every path is TLS-terminated). TLS and hop-by-hop
hardening on the proxy remain the operator's responsibility.

The framework cannot enforce application authorization or business rules.
Object ownership checks, tenant isolation, and workflow-specific abuse limits
belong to the application; Sefir's job is to make them explicit, testable, and
hard to forget once the auth module lands.

## 2. Assets

- **Application availability and resources:** CPU, memory, sockets, database
  connections, and outbound network access.
- **Request and response integrity:** the route matched, handler executed, and
  status/body returned are the ones the developer intended.
- **Confidentiality:** secrets, internal error details, API surface (when docs
  are disabled), and user data.
- **Identity and authorization context:** future sessions, tokens, API keys,
  and policy decisions.
- **Supply chain:** crate dependencies, build and release pipelines, and
  published artifacts.

## 3. Trust boundaries and data flow

```text
 untrusted client
       │  HTTP request (headers, path, query, cookies, body)
       ▼
 [ reverse proxy / TLS termination ]  ← operator-managed in v0.1
       │
       ▼
 ┌──────────────────────────── Sefir process ────────────────────────────┐
 │ 1. request-ID layer: strips client x-request-id, sets fresh UUID      │
 │ 2. tracing layer + response request-ID propagation                    │
 │ 3. security middleware: URI/header limits, host allowlist, CORS,      │
 │    trusted-proxy resolution, rate limit, concurrency cap, timeout     │
 │ 4. panic-catching layer → sanitized 500 Problem Details                │
 │ 5. body-limit layer + router: method/path match, 404/405 fallbacks    │
 │ 6. extractors: Json / Validated / Query / Path / State                │
 │       └─ structural parsing, body limit, Validate rules              │
 │ 7. handler → application state (SefirState) and business logic        │
 │ 8. response: Json / NoContent / ApiError → Problem Details            │
 │    ← security headers are added on the way out to every response      │
 └───────────────────────────────────────────────────────────────────────┘
       │
       ▼
 logs (server-side only)     optional docs routes (/openapi.json, /docs)
```

The main boundary is between untrusted request data and typed handler inputs.
A second boundary is between internal error detail (logs) and client-visible
Problem Details. A third, currently unimplemented, boundary is between an
authenticated principal and the resources a handler acts on. A fourth boundary
is outbound: when an application makes an HTTP call to a URL influenced by a
request, `SafeHttpClient` validates scheme, host, port, resolved addresses,
pins the verified address, and re-validates each redirect before egress.

## 4. Threat analysis and control status

Status values: **Implemented** (in v0.1, tested), **Partial** (some protection
exists but gaps remain), **Planned** (not present; scheduled).

| # | Threat | Current controls (v0.1) | Status | Planned controls |
|---|---|---|---|---|
| 1 | **Broken object-level authorization (BOLA/IDOR)** — user A reads or modifies user B's resource | `AuthUser` identifies the principal; `require_subject(expected_owner)` provides an explicit ownership check with generic `403 forbidden`; end-to-end test proves user-b cannot delete user-a's item. Typed extraction and separate output DTOs remain. No automatic data access or implicit ownership; handlers must call the check. | Partial | `examples/secure-api` with ownership tests, route policy checklist, DB-backed example |
| 2 | **Broken authentication** — credential stuffing, token forgery, session fixation | `sefir-auth` (default feature `auth`): `PasswordHasher` Argon2id with enforced OWASP-minimum parameters, unique salts, `verify_or_dummy` timing equalization for unknown accounts; asymmetric-only JWT verification (RS/PS/ES/EdDSA) with pinned algorithms, required `kid`/`typ`, `exp`/`nbf`/`iat`/`iss`/`aud`/`sub`, rejection of embedded-key headers, atomic JWKS refresh/rotation; opaque 32-byte sessions stored only as hashes, `__Host-` Secure HttpOnly cookie defaults, idle + absolute expiry, revocation; per-session CSRF synchronizer token on unsafe methods; hashed `sfk_` API keys with expiry and revocation. Invalid bearer tokens never fall back to cookies. Refresh tokens are rotating opaque family tokens: atomic consume, whole-family revocation on replay of a consumed token, fail-closed concurrent rotation, expiry and family revocation; linked sessions (created through `issue_with_session`/`rotate_with_session` and used in `examples/secure-api`) are retired on rotation and all revoked on replay. Secret-free audit events cover auth success/failure, CSRF failures, and refresh outcomes. Optional `oidc` feature implements Authorization Code + PKCE (S256): discovery via `SafeHttpClient` with exact issuer match and HTTPS enforcement (test-only insecure flag), state/transaction-expiry checks before token exchange, nonce constant-time match, azp rules for multi-audience tokens, at_hash for RS/PS/ES, asymmetric-only ID-token verification with pinned alg/kid, form-POST token exchange with verifier and optional client secret, and one JWKS-refresh retry on unknown kid; mock-provider tests cover happy path and state/expiry/nonce/azp/signature/PKCE/token-endpoint failures. Login throttling combines the edge rate limiter with `LoginLimiter` per-account failure lockout (hashed identifiers, bounded table, process-local); test suite covers uniform login failures, tampering, algorithm confusion, wrong issuer/audience/typ/kid, expiry, rotation, refresh replay, CSRF and revocation. MFA primitives (`totp-rs` TOTP with replay-step tracking, 96-bit recovery codes with constant-time hash lookup, redacted enrollment, `TotpSecretCipher` XChaCha20-Poly1305 at-rest encryption bound to the account subject) and `MfaChallengeManager` single-use hashed challenges are exercised end-to-end in `examples/secure-api`: enrollment returns secret/URL/recovery codes once and stores only the sealed secret, login returns a cookie-less challenge, `/auth/mfa/verify` consumes the challenge before checking TOTP/recovery and rejects replayed steps and reused recovery codes. Not yet: built-in framework login endpoints, DB/Redis stores, durable KMS/secret-manager key lifecycle and rotation, live-provider OIDC interoperability, provider refresh tokens/back-channel logout. | Partial | Live OIDC provider tests and callback example, built-in MFA login helper, durable stores/audit sink (including durable login limiter), mutation-testing gate |
| 3 | **Broken object property-level authorization / mass assignment** — client sets `is_admin`, `owner_id`, `role` | Handlers receive typed DTOs; fields that do not exist on the DTO cannot be assigned. `#[serde(deny_unknown_fields)]` and the matching `additionalProperties: false` schema are easy to enable and used in the Todo example's input DTOs. Output DTOs are separate types in examples. | Partial | Strict DTO mode in templates and docs; derive-generated redaction helpers; tests that extra fields are rejected |
| 4 | **Unrestricted resource consumption** — huge JSON, slow bodies, many concurrent requests, expensive validation | Security middleware enforces a configurable 2 MiB body limit via Axum's body-limit layer, an 8 KiB URI limit, 100 headers / 8 KiB per value, a 30 s request timeout, an optional concurrency cap (excess returns `503 overloaded`), and an optional bounded per-peer rate limit (`429 rate_limited`, `Retry-After`) with an optional Redis-backed shared limiter (`redis` feature, fail-closed on backend errors). Per-route JSON body limits can override the global limit higher or lower via `body_limit = <bytes>` on a route attribute. Derived `length`/`range` rules bound accepted values; cursor pagination caps page size at 100 and cursor size at 2048 bytes; the `Multipart` extractor bounds uploads to 32 parts, 128-byte names, 255-byte filenames, 64 KiB text parts, 8 MiB file parts, and 16 MiB decoded total by default (`MultipartLimits` override) with the body-limit layer still capping the raw body, returning typed 400/413/415/422 Problem Details and metadata-only Debug output. `SpooledMultipart` streams file parts to `0600` temp files with configurable directory/limits and drop/persist cleanup; `detect_file_kind`/`validate_upload_content`/`sanitize_file_name` reject unknown/disallowed magic (`422`), MIME/magic mismatches, and path-like names. Non-identity `Content-Encoding` requests (compressed uploads) are rejected with `415 unsupported_content_encoding`, so decompression bombs are not reachable. Malware scanning and final storage authorization remain application responsibilities. | Partial | Malware scanning integration and live load/soak tests, JSON depth limits |
| 5 | **Broken function-level authorization** — calling admin endpoints directly | `AuthUser` plus explicit `Rbac` map and `require_role` / `require_any_role` / `require_permission` / `require_scope` helpers; missing/invalid credentials yield `401`, insufficient role/scope/permission yields generic `403` (`insufficient_scope` for scopes). Tests cover member vs admin across sessions, JWT, and API keys. There is no automatic default-deny middleware: routes that do not extract `AuthUser` (or `OptionalAuthUser`) perform no authentication check. | Partial | `examples/secure-api`, route guard helpers or lint/template checks, expanded role matrix tests, audit events |
| 6 | **Unrestricted sensitive business flows** — repeated coupon use, credential stuffing, spam | Typed input validation; `sefir-data` idempotency-key middleware fingerprints unsafe requests (method, path/query, credentials, body) and replays stored non-5xx responses, rejecting mismatched reuse with `409 idempotency_conflict`. Default store is process-local with a pluggable `IdempotencyStore`. | Partial | Shared/Redis idempotency store, strict per-route rate limits, anti-automation hooks, one-time tokens |
| 7 | **Server-side request forgery (SSRF)** — server fetches attacker-chosen URL | Optional `SafeHttpClient` (feature `client`): HTTPS-only default, host/port allowlists, userinfo rejected, every DNS answer must be public (IPv4/IPv6 special-use, loopback, private, CGNAT, link-local/metadata, documentation, NAT64, 6to4, Teredo, ORCHID blocked; IPv4-mapped IPv6 canonicalized), verified address pinned with `.resolve`, proxy env settings disabled, redirects followed manually with full re-validation on every hop, redirect/size/time limits. Collected by local-server tests. Applications must still use it for any request-influenced URL; direct `reqwest` use is outside the framework's control. | Implemented (opt-in feature) | Webhook signature/replay helpers, custom headers with cross-origin stripping rules, connection pooling with a validated resolver, periodic review of special-use IP ranges |
| 8 | **Security misconfiguration** — verbose errors, permissive CORS, missing headers, exposed docs, spoofed proxy headers | Problem Details for all framework errors; `internal_from` hides internal detail; `x-request-id` from clients is stripped; docs are opt-in; `.env` is not loaded automatically; no Server version banner. `Security::default()` adds CSP `frame-ancestors 'none'`, nosniff, frame denial, referrer/permissions policies, COOP/CORP to every response, including errors. CORS is deny-by-default with explicit origin/method/header allowlists; wildcard origin + credentials and wildcard request headers panic at configuration time. Host allowlist is available. Forwarded headers are ignored unless the direct peer is a configured trusted proxy: `X-Forwarded-For` is walked right to left and single-value `X-Forwarded-Proto: https` enables HSTS; malformed chains fall back to the direct peer. `Secret<T>` redacts and zeroizes secrets and `redact_config_json` recursively redacts sensitive keys in diagnostics. `App::validate_production()` refuses an empty host allowlist, disabled timeout, missing global rate limit, disabled CSP/nosniff/HSTS (or HSTS `max-age=0`), missing HTTPS detection (`assume_https` or `trusted_proxies`), enabled docs or unprotected MCP, local-dev session cookies, non-`__Host-` cookie names, disabled JWT `typ` checks, excessive JWT leeway, auth without an audit sink, enabled `DebugSettings` flags (echo internal errors/log bodies/expose DB errors/insecure transport), exposed readiness details, or non-HTTPS OTLP endpoints (preflight). RFC 7239 `Forwarded` is parsed with trusted-proxy right-to-left resolution and conflicting proto values fail closed. Session CSRF uses a per-session synchronizer token in `X-CSRF-Token` on unsafe methods. | Partial | Application-specific config-secret review, self-hosted docs/CSP recipe |
| 9 | **Improper inventory management** — undocumented or forgotten endpoints, stale versions | OpenAPI 3.1 is generated from registered routes, hidden routes can be excluded, docs can be disabled by not calling `.docs(...)`, MCP exposes read-only route metadata (flagged by preflight), and `sefir routes` scans source for route attributes (table/JSON). | Partial | Deprecation/sunset headers, spec-vs-router contract test, API versioning helpers, CI route inventory diff |
| 10 | **Unsafe consumption of external services** — trusting oversized or malicious upstream responses | Optional `SafeHttpClient` (feature `client`) bounds response size and time, follows redirects only after revalidating them, and is used by the OIDC client; applications must still validate upstream DTOs. | Partial | Schema-validated upstream DTOs, webhook HMAC/timestamp/replay window helpers |
| A | **Injection** — SQL, path traversal, header/CRLF injection, XSS through API responses | Strongly typed DTOs; `Json<T>` and `Path<T>` reject malformed values; `ApiError` writes JSON via Serde, not string concatenation; email validation rejects whitespace/control characters. Database access uses SeaORM `Statement`/`Value` bindings through `sefir-data`; no string interpolation of user input. No file-serving helper yet. | Partial | Parameterized SeaORM helpers/entity migrations, traversal-safe signed file responses, response-header validation, ReDoS-safe custom validation rules |
| B | **Information disclosure through errors** — SQL, paths, secrets in responses | `ApiError::internal_from` logs the source and returns "An unexpected error occurred."; tests assert secrets do not appear; 404/405/extractor errors reveal no internals. Serialization failures during `Json` response conversion also go through `internal_from`. | Implemented (for covered paths) | Panic-catching layer, log redaction for future `Secret<T>` and auth modules, review of every new reject path |
| C | **Log injection and correlation spoofing** | Client-supplied `x-request-id` is removed before a fresh UUID is generated and propagated. Request tracing is structured. | Implemented | Configurable trusted-proxy request IDs for operators who terminate at a trusted gateway; log field redaction |
| D | **Panic or crash** | `CatchPanicLayer` wraps handlers inside the security middleware. Unwinding panics are logged server-side (including the payload text) and returned as sanitized `500 internal_error` Problem Details with security headers and a request ID. Tokio isolates task panics outside the HTTP layer as before. Request body/URI/header limits and timeouts bound common crash vectors. | Implemented | Continue removing `unwrap`/`expect` from request-driven paths; fuzz targets and a tested panic-free CI policy |
| E | **Cross-site request forgery / cross-origin reads** | CORS is deny-by-default with an explicit origin/method/header allowlist. Preflights from unlisted origins, methods, or headers return `403` Problem Details before reaching a handler; actual requests from unlisted origins receive no `Access-Control-Allow-*` headers; `Vary: Origin` is added. Cookie-authenticated sessions require the per-session synchronizer token in `X-CSRF-Token` on unsafe methods, validated by the `AuthUser` extractor; `SameSite=Lax` cookies are the default. | Partial | `Origin`/`Sec-Fetch-Site` defense-in-depth checks, ZAP/browser CSRF test evidence |
| F | **Denial of service via algorithmic complexity** | `length` limits bound string/collection validation work; no user-supplied regex rule exists. Request timeouts, concurrency cap, rate limiting (including optional Redis), URI/header/body limits, and panic catching reduce single-request and flood risk. JSON nesting depth is not explicitly configured beyond library defaults. Fuzz harnesses exist and a nightly workflow runs them, but sustained timed evidence is not yet recorded. | Partial | JSON depth limits, decompression-bomb protection if decompression is added, recorded nightly fuzz duration/evidence, load-test evidence |
| G | **Supply chain compromise** | Minimal dependency set; workspace crates forbid `unsafe`; lockfile committed; CI runs `cargo-audit` and `cargo-deny`; actions pinned to commit SHAs with read-only permissions. | Partial | Trusted publishing via OIDC, signed tags/releases, SBOM, dependency-review action, periodic dependency review, optional `cargo-vet` |
| H | **Documentation surface exposure / third-party script risk** | Docs are opt-in; `/openapi.json` only exists with `.openapi(...)`; `/docs` only with `.docs(...)`. The page loads Scalar from jsDelivr and sets `referrer` to `no-referrer`. | Partial | Self-hosted docs assets, CSP guidance, production mode that refuses or warns when docs are enabled, optional auth for docs |

## 5. Security requirements and invariants

1. Any request-driven rejection MUST be representable as an `ApiError` or a
   framework Problem Details response; no `unwrap` on untrusted input.
2. `ApiError::internal_from` and equivalent internal paths MUST NOT copy the
   source error into the response body.
3. New request headers used for identity or correlation MUST NOT be trusted
   from arbitrary clients.
4. Validation constraints exposed in OpenAPI MUST come from the same attributes
   that runtime validation enforces; mismatch is a bug and release blocker.
5. The framework MUST NOT provide a convenience that hides an authorization
   boundary. Any future "current user" helper must be explicit in handler
   signatures.
6. New dependencies require a documented reason, license check, and audit.

## 6. Known gaps (explicit risk acceptance)

- **Not internet-ready without an edge:** security headers, CORS, limits, rate
  limiting, timeouts, panic catching, trusted-proxy handling, OIDC PKCE, refresh
  rotation with linked-session revocation, MFA helpers plus an example login
  ceremony, audit hooks plus a durable HMAC-chained file sink, and
  encrypted MFA secret storage are in place, but durable auth stores/remote
  audit collection, built-in framework login endpoints, and a complete
  fail-closed production profile are still missing. The current
  `validate_production` preflight checks host allowlist, timeout, global rate
  limit, CSP/nosniff/HSTS, HTTPS detection, and docs. Use only behind a
  hardened edge or in local/development environments.
- **Authentication is extractor-based, not global.** Only handlers using
  `AuthUser` or `OptionalAuthUser` invoke authentication and authorization.
  Route-level `security = "bearer"` is OpenAPI metadata only.
  `examples/secure-api` is the end-to-end reference template.
- **OIDC scope:** the optional client implements Authorization Code + PKCE
  protocol pieces, but applications must still provide login/callback routes,
  persist and delete the login transaction, handle provider `error` callbacks,
  and create their own app session. Provider refresh tokens and back-channel
  logout are not handled; `at_hash` is not defined for EdDSA and is not checked
  there; live-provider interoperability is not yet tested; the test-only
  insecure HTTP flags must stay off in production.
- **Auth feature gaps:** TOTP/recovery-code helpers and a single-use challenge
  manager exist, and `examples/secure-api` demonstrates the full password →
  MFA challenge → TOTP/recovery → session ceremony, but there is no built-in
  framework login endpoint; the example seals TOTP secrets with an ephemeral
  per-process key but has no KMS/secret-manager persistence or key rotation;
  MFA enrollment and sensitive admin mutations require recent re-authentication
  in the example, but there is no persistent MFA-challenge store. Redis stores
  are available (`redis-store` feature) but assume one Redis primary/shared
  cluster slot, hash/set auth records have no per-record TTL cleanup (run
  `purge_expired[_at]` on a schedule), and Redis TLS/auth hardening is
  operator-owned; PostgreSQL stores (`sea-orm-store`, with `sqlx-store` as a
  compatibility alias) require operator-run schema and scheduled cleanup
  (`purge_expired[_at]`), support only PostgreSQL currently, and stores'
  Debug/database URLs must not be logged; `examples/production` uses these
  stores with scheduled cleanup, while `examples/secure-api` remains in-memory
  for demo tests. No automatic
  Argon2 calibration. `LoginLimiter` is process-local, keys accounts by a
  SHA-256 hash of the supplied normalized account name, and allows an attacker
  to lock a known account for the lockout window. Refresh-token replay revokes the refresh
  family and sessions linked through the linked API, but sessions created
  independently of `RefreshTokenManager` are not tracked; custom stores must
  implement `family_session_ids`/`delete_by_id` for linked revocation.
  `examples/secure-api` is in-memory and uses non-`Secure` local-development
  cookies and demo passwords. The embedded `/admin` panel is a demo/reference
  template: fixed demo accounts, no recent-reauth gate for admin key
  creation/revocation, no pagination/user CRUD, CSRF token kept in
  `sessionStorage` (readable by XSS; strict self-only CSP and React escaping
  reduce risk, and the token alone cannot authenticate without the HttpOnly
  session cookie). Argon2 calibration measures the machine it runs on and
  returns best-effort bounded parameters; it is not a substitute for tuning and
  re-checking on the production CPU class. `FileAuditSink` provides durable
  HMAC-chained lines, but assumes one writing process per file, has no key
  rotation, and tail truncation needs external anchoring; no remote/batched
  collector ships. Cookie CSRF uses a per-session
  synchronizer token returned in the login response body; it must be kept away
  from persistent storage where possible and is enforced only when an auth
  extractor runs. Refresh tokens are returned in the example's JSON bodies;
  browser clients should use HttpOnly refresh cookies once a CSRF strategy for
  the refresh endpoint exists.
- **MCP endpoint is read-only metadata.** `McpRbacAuthorizer` provides
  built-in API-key/JWT/session authentication and per-tool/resource/prompt
  `Rbac`/scope checks (`mcp:access` base) with `mcp_access_allowed`/
  `mcp_access_denied` audit events; `McpConfig::authorizer` remains available
  for custom policy, and an optional shared static bearer token restricts
  access with no per-user identity or rotation. Hidden route metadata is denied
  by default (`allow_hidden_routes(false)`); enabling it should require the
  separate `mcp:routes:hidden` permission. The `mcp` feature exposes route
  metadata, OpenAPI, and conventions over `/mcp` without handlers/state/secrets;
  production preflight flags it unless explicitly allowed, and metadata never
  enforces handler authorization. Deeply nested JSON is bounded by the parser
  recursion limit, body limits return Problem Details, and `/mcp` passes
  through the standard rate limiter; `fuzz/fuzz_targets/mcp_json.rs` covers
  arbitrary JSON-RPC bodies.
- **CORS is not access control.** It only tells browsers when cross-origin
  reads are allowed; non-browser clients ignore it, and server-side callers
  remain governed by authentication and authorization enforced by handlers and
  extractors.
- **Trusted proxy scope:** RFC 7239 `Forwarded` is parsed when present and
  preferred over `X-Forwarded-For` / single-value `X-Forwarded-Proto`, and only
  from peers in `Security::trusted_proxies`. Other `X-Forwarded-*` headers are
  ignored. Multi-hop/repeated or conflicting proto values disable HSTS for that
  request; malformed values fall back to the direct peer. Handlers reading
  `ConnectInfo<SocketAddr>` still see the proxy address; use the `ClientIp`
  extractor for the derived client address. Misconfigured proxies that do not
  append/sanitize forwarding headers can weaken the model; list only
  controlled infrastructure.
- **Rate limiter scope:** fixed-window, keyed by the derived client IP (or
  proxy IP when forwarding data is absent/malformed). The default in-memory
  limiter is process-local, does not coordinate across instances, is not
  per-route or per-account, and only bounds memory at 100,000 tracked keys; its
  lock is poisoned-recovering rather than fail-closed. The optional `redis`
  feature provides `RedisRateLimit` (atomic Lua fixed window) for shared
  limits across instances; it fails closed with `503 rate_limit_unavailable`
  on backend errors and has an opt-in live integration test run in CI.
- **SSRF client scope:** `SafeHttpClient` is opt-in (`client` feature), exposes
  only `get` and `post_json`, sends no caller-supplied headers or credentials,
  and builds a fresh client per hop (no connection pooling). It must actually
  be used for request-influenced URLs; direct `reqwest` or other clients in
  application code bypass these checks. `allow_private_networks(true)` and
  `allow_http(true)` deliberately disable protections and must be reviewed.
  The special-use IP list needs periodic maintenance.
- **Secret scope:** `Secret<T>` redacts formatting/serialization and zeroizes on
  drop, but equality is ordinary `PartialEq` (not constant-time), clones create
  independent copies, and `expose_secret()` returns the plain value by design.
  Use a constant-time comparison primitive for authentication secrets.
- **Docs UI dependency:** the HTML page loads a script from jsDelivr. Operators
  who enable docs should add a tailored CSP (the default CSP only sets
  `frame-ancestors 'none'` and does not block scripts) or wait for self-hosted
  assets.
- **Derive limits:** only non-generic structs with named fields are supported;
  recursive types would recurse during schema generation/validation and are not
  rejected at compile time. `#[serde(flatten)]` is not reflected in schemas or
  validation paths. `range` compares through `f64`, so 64-bit integer bounds
  above 2^53 can lose precision. Do not use recursive or flattened DTOs.
- **Email validation:** structural ASCII check only; rejects internationalized
  addresses and is not a deliverability check.
- **Path parameter docs:** for struct path extractors, missing schema
  properties fall back to a generic string in OpenAPI while runtime extraction
  still follows Axum; tests must cover documented parameters.
- **Body limit:** the configured body limit (2 MiB default) is global and can
  be overridden per route with `body_limit = <bytes>`. Multipart forms are
  parsed in memory with `MultipartLimits` (field count/name/filename, text,
  file, and total byte limits); `SpooledMultipart` additionally streams file
  parts to disk with drop/persist cleanup, and non-identity `Content-Encoding`
  is rejected with `415`. Limits are enforced by Axum's extractor body-limit
  layer; raw `Body` consumption outside supported extractors is not covered.
- **Request ID:** always server-generated. Legitimate upstream gateway IDs are
  not preserved yet.
- **Readiness endpoint disclosure:** `GET /readyz` reports only status and
  check status by default; raw check failure details are logged server-side
  and omitted from responses unless `ObserveConfig::expose_check_details(true)`
  is explicitly enabled for trusted/internal callers. Tests assert that
  failure details are absent by default.
- **Fuzzing and DAST:** fuzz targets exist in `fuzz/` and a timed nightly
  workflow runs them; sustained recorded evidence, ZAP baseline automation, and
  an independent audit remain pending.

## 7. Verification plan and evidence

| Control area | Evidence (current working tree) | Next evidence |
|---|---|---|
| Error boundary | `crates/sefir/tests/framework.rs::internal_errors_do_not_leak_details_and_keep_their_status`; `examples/todo/tests/api.rs` Problem Details assertions | Fuzz inputs that trigger every rejection variant; snapshot error bodies |
| Panic boundary | `crates/sefir/tests/security.rs::panics_return_sanitized_problem_details_with_security_headers` | Fuzz-driven panic hunt; review of remaining `unwrap`/`expect` calls |
| Request ID trust | `crates/sefir/tests/framework.rs::client_supplied_request_ids_are_replaced`; `tests/security.rs::default_headers_request_ids_and_fallbacks_apply_together` | Trusted upstream ID preservation behind an explicit gateway option |
| Trusted proxies | `sefir-security` tests `forwarded_headers_from_untrusted_peers_are_ignored`, `trusted_proxy_forwarded_for_is_walked_right_to_left`, `hsts_uses_forwarded_proto_only_from_trusted_peers_with_one_value`, plus RFC 7239 `forwarded` parser/malformed fallback tests; facade `client_ip_extractor_uses_forwarded_header_only_from_trusted_proxies` | Multi-hop integration tests with a real proxy |
| SSRF client | `sefir-security` tests `blocks_private_special_and_metadata_addresses`, `allows_public_unicast_addresses`, `rejects_bad_urls_schemes_ports_hosts_and_local_targets_without_network`, `follows_validated_redirects_and_rewrites_post_on_303` | Live DNS rebinding simulation with a controllable resolver; webhook signature helper tests; periodic IP-range review |
| Secrets | `sefir-core` `secret::tests` for redaction, serialization, deserialization, and expose round-trip | Constant-time comparison helper for auth; config dump tests once config loading exists |
| Production preflight | `crates/sefir/tests/security.rs::production_preflight_requires_hardened_security_and_no_docs` and `production_preflight_reports_insecure_auth_configuration`: hardened pass, trusted-proxy pass, timeout/rate-limit/CSP/nosniff/HSTS/zero-HSTS/HTTPS-detection/docs failures, local-dev session cookie/JWT/audit failures | Debug-setting checks, arbitrary config-secret redaction, and live checks against `examples/production` |
| Recent re-authentication | `sefir-auth` `recent_auth::tests`: expiry/ttl boundaries, extension, revocation, pruning, invalid config/session ids, redacted Debug; `examples/secure-api` tests: admin mutations blocked before confirmation (`403 reauthentication_required`), wrong password `401` + audit failure, successful confirm allows keys/session/refresh mutations, MFA-enrolled account must complete single-use recovery-code challenge, logout clears freshness; admin SPA smoke covers confirm dialog + retry | Shared multi-instance store test, MFA TOTP re-auth e2e in browser, TTL-expiry e2e with clock control |
| MCP endpoint (`mcp` feature) | `crates/sefir/tests/mcp.rs`: initialize/version negotiation, notifications `202`, `ping`, tools/list, `list_routes` hidden/tag/method filters, `get_route`, `get_openapi`, `framework_info`, resources, prompts, errors, deep-nesting and body-limit `413`, rate limiting `429`, Streamable HTTP handshake flow, hidden-route policy, operation-aware custom authorizer, optional bearer token; `crates/sefir/tests/mcp_auth.rs`: `McpRbacAuthorizer` API-key/scope/session+CSRF auth, per-tool/resource permissions, hidden permission denial, permission overrides, audit events without secrets; `fuzz/fuzz_targets/mcp_json.rs` fuzzes bodies | Interactive third-party desktop client live matrix runs (HTTP-level conformance and documented compatibility matrix exist), static bearer token expiry/automatic rotation |
| Admin panel template | `examples/secure-api` API tests: admin-role-only summary/users/sessions/refresh-families/API-keys/audit, member `403` and anonymous `401`, one-time raw key + hash-free lists, key auth on `/todos`, session/family revocation effects, audit filters/targets, secret-free audit output, embedded asset CSP/no-store/immutable/404 behavior; admin smoke script (`npm run smoke`) covers browser dialog/filter/theme/mobile/logout flows | Real persistence/user CRUD, recent-reauth gate for admin mutations, UI localization, automated CI browser run, CSP report-only monitoring and XSS review with a pentest |
| Security headers / HSTS | `crates/sefir-security/src/lib.rs::tests::default_security_headers_are_added`, `hsts_is_only_emitted_for_https_requests` | Header audit against OWASP Secure Headers Project and a browser-facing example |
| CORS | `crates/sefir-security/src/lib.rs::tests::cors_preflight_and_actual_requests_follow_the_allowlist`, `cors_wildcard_omits_credentials_and_echoes_star`; `crates/sefir/tests/security.rs::cors_preflight_and_actual_requests_work_through_app` | ZAP/browser preflight tests against `examples/secure-api` |
| Passwords | `sefir-auth` `password::tests`: unique salts, correct/wrong verification, dummy verification, malformed hash handling, weak-parameter rejection, `needs_rehash` | Timing-distribution tests on target hardware; login throttling example; breached-password hook |
| JWT / JWKS | `sefir-auth` `jwt::tests`: pinned claims/issue+verify, expired/future/tampered tokens, wrong issuer/audience/typ/kid, `alg:none`/HS256/embedded-key headers, rotation with atomic bad refresh, invalid JWKS/config rejection | Live OIDC provider integration tests; mutation testing on claim/algorithm checks |
| Sessions and CSRF | `sefir-auth` `session::tests`: cookie hardening/parsing/clearing, idle/absolute expiry and revocation, CSRF binding/constant-time comparison; facade `tests/auth.rs`: login failure uniformity, missing/wrong CSRF rejection, cross-user token rejection, logout invalidation, optional-auth CSRF enforcement | DB/Redis session store tests; session-fixation/rotation-after-login tests; ZAP/browser CSRF tests |
| API keys | `sefir-auth` `api_key::tests`: hashed storage/redaction, tampering/malformed rejection, expiry deletion, revocation | DB store tests; API-key flow in `secure-api` |
| Refresh tokens and linked sessions | `sefir-auth` `refresh::tests`: rotation chain/family preservation, replay-triggered family revocation, isolation of other families, expiry/revocation/malformed rejection, concurrent-rotation fail-closed, linked session creation/rotation (previous session revoked) and reuse revocation of active linked sessions; `examples/secure-api` tests: rotation, pre-rotation cookie rejected, replay `401`, descendant revoked, active linked session rejected after reuse, audit actions | DB/Redis store atomicity and `family_session_ids`/`delete_by_id` tests |
| Redis auth stores | `sefir-auth` `redis_store::tests::redis_stores_roundtrip_and_atomic_operations` (live Redis in CI): session insert duplicate rejection, touch preserves arrays, list, delete_by_id; refresh insert/consume replay rejection/family sessions/family revoke/revoke/list; API key HSETNX duplicate rejection/get/list/delete; prefix isolation; only hashes/public ids stored | PostgreSQL/SeaORM auth store integration tests, Redis TLS/auth configuration tests, load/concurrency test against live Redis |
| PostgreSQL auth stores | `sefir-auth` `postgres_store::tests::postgres_stores_roundtrip_and_atomic_operations` (live PostgreSQL in CI): schema idempotency, duplicate rejection, session touch/delete_by_id/list, refresh consume replay/family sessions/family revoke/revoke/list, API key get/expiry/list/delete, expired-row `purge_expired_at` for all three stores, SeaORM bound `Value` parameters; `sefir-data` `postgres_pool_migrations_and_transactions` (live PostgreSQL in CI): SeaORM connection, SQL migration checksum runner, transaction extractor/rollback; only hashes/public ids/JSON lists stored | `Tx`-combined app auth consistency test, connection-pool load test, schema migration upgrade test, scheduled cleanup job wiring |
| Shared recent-auth / login throttle | `sefir-auth` `redis_store::tests::redis_shared_recent_auth_and_login_limiter_work_across_clients` (live Redis in CI): two clients sharing recent-auth expiry/revocation and login lockout, normalization/isolation, lockout expiry reset, success clearing, invalid config/session id; cleanup tests for Redis/PostgreSQL expired sessions, refresh tokens, and API keys | Wiring Redis backends into example/admin template, clock-skew/load tests, self-hosted scheduled cleanup jobs |
| Audit hooks | `sefir-auth` `audit::tests`, `audit_file::tests` (HMAC chain append/reopen/verify, wrong key, reorder, middle deletion, event edit, tail truncation anchor difference, redaction, concurrent writes), facade `tests/auth.rs::authentication_events_are_audited_without_credentials`, `examples/secure-api` audit test (events contain actions/subjects; serialized output contains no cookie/CSRF/refresh/API-key/password) | External tail anchoring integration, batched/remote forwarding, file key rotation procedure, log pipeline redaction tests |
| MFA helpers and ceremony | `sefir-auth` `mfa::tests`: RFC 6238 SHA-1/SHA-256/SHA-512 test vectors, enrollment URL/secret shape + Debug redaction, replay step rejection, skew window, malformed/wrong codes, recovery-code normalization/constant-time lookup/removal, `generate_totp` roundtrip, challenge single-use/expiry/redaction, invalid config/secret rejection; `totp_cipher::tests`: roundtrip, unique nonces, subject/key binding, tamper/malformed rejection, key export/import, redaction; `examples/secure-api` test: authenticated enrollment + CSRF, duplicate-enroll `409`, login challenge without cookie, challenge consumed before verification, TOTP replay rejection, recovery-code normalization + one-time use, audit actions, secret-free audit output | Built-in framework MFA login helper, durable KMS/secret-manager key lifecycle and rotation, recent-reauth enrollment, DB/Redis-backed challenge store with atomic consume, concurrent recovery-code consumption test |
| Per-account login limiter | `sefir-auth` `throttle::tests`: lockout after max failures, unlock/reset after lockout, account isolation and normalization, failure-window reset, success clearing, invalid config; `examples/secure-api` test: lockout of alice, bob unaffected, unknown usernames throttled identically | Shared/DB-backed counter tests; risk-based challenge / DoS-resistance review |
| OIDC / PKCE | `sefir-auth` `oidc::tests` with a local mock provider: discovery + PKCE S256 authorization URL, happy-path code exchange and ID token; state/expiry/missing-code rejection before token exchange; wrong nonce/azp/signature; at_hash helper; token endpoint error and verifier/challenge mismatch; transaction redaction; multi-audience + azp acceptance | Live-provider interoperability (RSA/EC, discovery failure matrix), app callback example with single-use transaction deletion, provider refresh/back-channel logout handling |
| Authorization / RBAC | facade `tests/auth.rs`: member/admin across sessions, JWT, and API keys; ownership rejection; invalid-bearer-over-cookie precedence; `examples/secure-api` tests: viewer cannot write, non-owner delete gets `404`, admin-only audit | Mutation testing threshold; expanded role/ownership matrix |
| Password hashing and calibration | `sefir-auth` `password::tests`: Argon2id PHC hashes with unique salts, verify/reject, dummy timing equalization and malformed-hash safety, OWASP-minimum rejection, `needs_rehash`; calibration tests cover default settings, invalid target/memory/iterations/parallelism, minimum clamp, and bounded unreachable-target search | Production-CPU calibration measurements and rehash-on-login flow tests in the example |
| Limits, timeout, concurrency | `sefir-security` tests `oversized_uri_and_headers_are_rejected_with_problem_details`, `slow_handlers_time_out_with_503_and_security_headers`, `concurrency_cap_rejects_excess_in_flight_requests`, compressed-body 415 rejection; facade `body_limit_from_security_config_is_enforced`, `route_body_limit_overrides_the_global_limit`; `tests/multipart.rs`: text/file/repeated fields, metadata-only Debug, OpenAPI `multipart/form-data`, 415 wrong/missing Content-Type, 400 malformed/truncated, 413 field count/name/filename/file/text/total limits and route body_limit, 422 invalid UTF-8; `tests/upload.rs`: spooling cleanup/persist, safe filename, magic/MIME validation, limits, compressed-body 415, OpenAPI metadata; `fuzz/fuzz_targets/multipart.rs` | Load/soak tests, malware scanning integration |
| Rate limiting | `sefir-security` unit tests for window reset/isolation/rounding, custom limiter decisions, and backend-error fail-closed `503`; facade `security_builder_configures_hosts_rate_limit_and_headers`, `rate_limits_are_separate_for_different_peer_addresses` (including spoofed `X-Forwarded-For`); `redis_limit` decision tests plus ignored live Redis test (`REDIS_URL`) run in CI | Evalsha/concurrency stress checks, load-test evidence |
| Validation ↔ schema parity | `crates/sefir/tests/framework.rs::openapi_schema_reflects_validation_rules_and_renames`; runtime validation matrix test; `trybuild` UI tests for diagnostics | Property tests generating DTOs and comparing schema/runtime outcomes |
| Body size limits | `crates/sefir/tests/framework.rs::oversized_json_bodies_are_rejected_with_413`; `tests/security.rs::body_limit_from_security_config_is_enforced` | Per-route limit tests |
| Memory safety | `#![forbid(unsafe_code)]` via workspace lints | Miri only if an approved `unsafe` exception ever exists |
| Dependency health | `cargo audit` and `cargo deny` in CI; `Cargo.lock` committed | SBOM, signed releases, trusted publishing before 1.0 |
| Supply chain | Actions pinned to SHAs; read-only token; no long-lived publish tokens | SLSA provenance, dependency review, release signing |

## 8. Open questions for the next revision (v0.2)

- What should the production-profile failure list be, and which checks can be
  enforced without breaking local development?
- Should docs be disabled by default in production mode, and how should
  self-hosted assets be packaged?
- How will trusted proxy ranges be configured and tested against spoofed
  `X-Forwarded-For` / `Forwarded` chains?
- Which rate-limit algorithm and keying strategy balance abuse resistance with
  user privacy (IP truncation, hashing, retention)?
