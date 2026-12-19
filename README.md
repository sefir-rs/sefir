<p align="center">
  <img src="branding/sefir-logo.png" alt="Sefir — Rust Web Framework" width="640" />
</p>

# Sefir

**Secure-by-default, FastAPI-style APIs in Rust.**

[![crates.io](https://img.shields.io/crates/v/sefir.svg)](https://crates.io/crates/sefir)
[![docs.rs](https://img.shields.io/docsrs/sefir)](https://docs.rs/sefir)
[![CI](https://github.com/sefir-rs/sefir/actions/workflows/ci.yml/badge.svg)](https://github.com/sefir-rs/sefir/actions/workflows/ci.yml)
[![MSRV](https://img.shields.io/badge/MSRV-1.89-blue.svg)](Cargo.toml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

Sefir (Turkish for *envoy* or *messenger*) is an open-source web API framework
that pairs attribute-based route definitions and automatic OpenAPI 3.1 docs
with Rust's type safety, Tokio's async runtime, and RFC 9457 Problem Details.

> **Project status: pre-1.0, experimental.** `0.1.0` is published on
> [crates.io](https://crates.io/crates/sefir). The API is unstable and the
> project has **not** been independently audited. The HTTP security
> baseline is largely in place (security headers, CORS, limits, timeouts, rate
> limiting, panic catching, trusted-proxy handling including RFC 7239
> `Forwarded` and the `ClientIp` extractor, an optional SSRF-safe outbound
> client, `Secret<T>`, an optional Redis shared rate limiter, and a growing
> production preflight), and the v0.3 authentication core has landed: Argon2id
> passwords, asymmetric JWT/JWKS, opaque sessions with CSRF protection, hashed
> API keys, role/scope checks, rotating refresh tokens with reuse detection,
> audit event sinks, an optional OIDC Authorization Code + PKCE client,
> TOTP/recovery-code helpers, per-account login lockout, and an
> `examples/secure-api` walkthrough (including the full password → MFA
> challenge → TOTP/recovery → session flow and an embedded React/shadcn-style
> admin panel template at `/admin` with typed admin APIs). The data layer
> (`sefir-data`: SeaORM connections, migrations, transactions, cursor
> pagination, idempotency keys, ETag preconditions), observability (`sefir-observe`:
> Prometheus metrics, liveness/readiness), and the `sefir` CLI (`new`, `dev`,
> `routes`, `openapi`, `doctor`, `keygen`) have landed, with a PostgreSQL +
> Redis production example and mdBook guide in `docs/book/`.
> Redis- and PostgreSQL/SeaORM-backed auth stores are optional (`redis-auth`,
> `postgres-auth` features), and shared Redis/PostgreSQL idempotency stores
> are available via `data`/`redis-data`; still missing: a built-in framework MFA
> login endpoint, ZAP baseline, live OIDC provider tests, and the full
> security evidence gates. Do
> not expose a Sefir app directly to the public internet without review. See
> [ROADMAP.md](ROADMAP.md) and [docs/security/threat-model.md](docs/security/threat-model.md).

## Why Sefir?

- **Route macros with explicit registration.** Handlers look familiar:
  `#[get("/todos/{id}")]`, `#[post("/todos", status = 201)]`. Register them with
  `routes![...]`; there is no hidden global route registry.
- **One source of truth.** `#[derive(Validate, Schema)]` reads the same
  `#[validate(...)]` rules for runtime validation and OpenAPI schemas, so the
  documentation cannot silently drift from behavior.
- **Typed extraction everywhere.** `Json<T>`, `Validated<Json<T>>`, `Query<T>`,
  `Path<T>`, and `State<T>` reject bad input with consistent Problem Details.
- **Safe error boundary.** Errors use `application/problem+json`; unexpected
  errors are logged server-side and return a generic message to clients.
- **Secure defaults from day one.** Security headers, URI/header/body limits,
  request timeouts, panic catching, and fresh request IDs are on by default.
  CORS is an explicit allowlist, forwarded headers are trusted only from
  configured proxy CIDRs, secrets can be wrapped in `Secret<T>` to redact and
  zeroize them, and docs are opt-in. Workspace crates forbid `unsafe` code.
- **SSRF-aware outbound calls.** The optional `client` feature ships
  `SafeHttpClient`: HTTPS-only by default, standard ports, public-address-only
  DNS validation, pinned resolution against rebinding, re-validated redirects,
  no proxy environment variables, and bounded responses.
- **Modular by design.** The core stays small; official security, auth, data,
  observability, and CLI crates are published as separate crates
  (`sefir-security`, `sefir-auth`, `sefir-data`, `sefir-observe`, `sefir-cli`).

## Quick start

```toml
# Cargo.toml
[package]
name = "greetings"
version = "0.1.0"
edition = "2024"

[dependencies]
sefir = "0.1"
serde = { version = "1", features = ["derive"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

```rust
use sefir::prelude::*;
use serde::Deserialize;

/// Request body for creating a greeting.
#[derive(Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
struct CreateGreeting {
    /// Who the greeting is for.
    #[validate(length(min = 1, max = 50))]
    name: String,
}

#[post("/greetings", status = 201, tag = "greetings", summary = "Create a greeting")]
async fn create_greeting(
    Validated(Json(input)): Validated<Json<CreateGreeting>>,
) -> ApiResult<Json<String>> {
    Ok(Json(format!("Hello, {}!", input.name)))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    sefir::init_tracing();
    App::new()
        .routes(routes![create_greeting])
        .openapi("Greetings API", "1.0.0")
        .docs("/docs") // opt-in; omit in production or protect it
        .serve("127.0.0.1:3000".parse()?)
        .await?;
    Ok(())
}
```

```bash
curl -i -X POST http://127.0.0.1:3000/greetings \
  -H 'content-type: application/json' \
  -d '{"name":"Ada"}'

# HTTP/1.1 201 Created
# content-type: application/json
# x-request-id: ...
# "Hello, Ada!"

curl -i -X POST http://127.0.0.1:3000/greetings \
  -H 'content-type: application/json' \
  -d '{"name":""}'

# HTTP/1.1 422 Unprocessable Entity
# content-type: application/problem+json
# {"type":"https://sefir.rs/problems/validation_error","title":"Validation failed",
#  "status":422,"detail":"One or more fields failed validation.",
#  "code":"validation_error","errors":[{"field":"name","code":"length",
#  "message":"length must be at least 1"}]}
```

In this repository, run the complete in-memory CRUD example and open
<http://127.0.0.1:3000/docs>:

```bash
cargo run -p sefir-example-todo
```

## What works in v0.1

| Area | Included |
|---|---|
| Routing | `#[get]`, `#[post]`, `#[put]`, `#[patch]`, `#[delete]`, `#[head]`, `#[options]`; explicit `routes![...]`; `status`, `body_limit`, `tag`, `summary`, `description`, `operation_id`, `security`, `hidden`, `body`, and `response` options |
| Extraction | Problem-Details-returning `Json<T>`, `Validated<Json<T>>`, `Validated<Query<T>>`, `Query<T>`, `Path<T>`, type-indexed `State<T>`, bounded `Multipart` (`MultipartLimits`: field count, names/filenames, text/file/total sizes; OpenAPI `multipart/form-data`; metadata-only `Debug`; 400/413/415/422 Problem Details), and disk-spooled `SpooledMultipart` (`SpooledMultipartConfig` directory/limits, temp-file cleanup/persist, `FileKind` magic detection, `validate_upload_content`, `sanitize_file_name`); request bodies with non-identity `Content-Encoding` are rejected with `415 unsupported_content_encoding` |
| Validation | `#[derive(Validate)]` with `length(min, max)`, `range(min, max)`, `email`, and `skip`; nested structs, `Option<T>`, and `Vec<T>` validation; paths follow serialized field names |
| Schemas & docs | `#[derive(Schema)]` sharing `#[validate(...)]` rules; OpenAPI 3.1 JSON at `/openapi.json`; opt-in Scalar docs page via `.docs("/docs")` |
| AI coding (MCP, optional `mcp` feature) | Read-only Model Context Protocol endpoint via `App::mcp(McpConfig::new())` (default `POST /mcp`): JSON-RPC `initialize`/`ping`/`tools`/`resources`/`prompts`; tools `list_routes`, `get_route` (schemas/params/limits), `get_openapi`, `framework_info`; resources `sefir://routes`, `sefir://openapi`, `sefir://framework`; hidden routes denied unless `allow_hidden_routes(true)`; built-in `McpRbacAuthorizer` (API key/JWT/session + `Rbac`/scopes, per-tool/resource/prompt permissions, `mcp_access_allowed`/`mcp_access_denied` audit events); production preflight flags it unless `allow_in_production(true)` |
| Errors | RFC 9457 `application/problem+json`; consistent 400/405/413/415/422/500 mapping; 404 and 405 fallbacks; `ApiError::internal_from` keeps internal details out of responses |
| Security (`sefir-security`) | On by default: CSP `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, restrictive `Permissions-Policy`, COOP/CORP; 8 KiB URI, 100-header / 8 KiB header-value, 2 MiB body limit; 30 s request timeout; panic catching into sanitized `500` Problem Details. Opt-in: host allowlist, explicit-allowlist CORS (wildcard + credentials rejected), concurrency cap, rate limiting, HSTS, trusted-proxy CIDRs with RFC 7239 `Forwarded` (preferred) or `X-Forwarded-For` right-to-left resolution and single-value `X-Forwarded-Proto`; `ClientIp` extractor for handlers. Feature `client`: `SafeHttpClient` with SSRF protections. Feature `redis`: shared `RedisRateLimit` (atomic Lua fixed window, fails closed with `503 rate_limit_unavailable`) |
| Secrets & production preflight | `Secret<T>` redacts `Debug`/`Display`/`Serialize` and zeroizes on drop; `redact_config_json` recursively redacts sensitive keys for diagnostics; `App::validate_production()` refuses an empty host allowlist, disabled timeout, missing global rate limit, disabled CSP/nosniff/HSTS, missing HTTPS detection (`assume_https`/`trusted_proxies`), enabled interactive docs or unprotected MCP, local-development session cookies, disabled JWT `typ` checks, excessive JWT clock-skew leeway, auth without an audit sink, enabled `DebugSettings` flags, exposed readiness details, and non-HTTPS OTLP endpoints (preflight, not a full audit) |
| Auth (`sefir-auth`, default feature `auth`) | Argon2id hashing enforcing OWASP-minimum parameters, dummy verification for unknown users, `needs_rehash`, startup calibration against a target hash duration (`PasswordHasher::calibrated`, bounded iterations); `JwtVerifier`/`JwtIssuer` with asymmetric algorithms only (RS/PS/ES/EdDSA), pinned algorithms, required `kid`/`typ`, claim validation with leeway, embedded-key header rejection, atomic JWKS refresh; opaque sessions with hashed tokens, `__Host-` secure cookie defaults, sliding idle + absolute expiry, revocation, and per-session CSRF synchronizer tokens required on unsafe methods; hashed, scoped, expiring, revocable API keys; `Rbac` + `AuthUser`/`OptionalAuthUser` extractors with explicit role/scope/permission/ownership helpers; rotating refresh tokens with atomic consume, family revocation on reuse, and optional linked-session revocation (rotation retires the previous session; reuse revokes every linked session); structured `AuditSink` hooks for auth success/failure/CSRF events; optional `oidc` feature: OpenID Connect Authorization Code + PKCE (S256) with discovery, `SafeHttpClient`-fetched JWKS/token endpoint, state/nonce/azp/at_hash checks, JWKS rotation retry, `parse_oidc_callback`/`OidcTransactionStore`/`MemoryOidcTransactionStore` and single-use `complete_callback` error handling; RSA/EC/EdDSA fixture and discovery-error/clock-skew tests (provider refresh tokens/back-channel logout explicitly out of scope per ADR-0026); MFA helpers: RFC 6238 TOTP enrollment/verification with replay-step tracking, skewed-window config, `generate_totp`, 96-bit one-time recovery codes with constant-time hash lookup, `MfaFactorService`/`MfaFactorStore` (memory/PostgreSQL stored sealed secrets, replay-safe TOTP/recovery verification), `MfaChallengeManager` single-use hashed challenges, `TotpSecretCipher` XChaCha20-Poly1305 at-rest encryption with subject-bound AAD, `SecretKeyProvider`/`InMemoryKeyProvider`/`FileSecretKeyProvider` and `VersionedTotpCipher` (`v2:` key-versioned ciphertexts, legacy `v1:` reads, `reencrypt` key-rotation migration), and `RecentAuth` per-session freshness windows (5-minute password + MFA re-confirmation required for sensitive admin/MFA-enrollment actions in `examples/secure-api`, with an admin SPA confirm-and-retry dialog); `FileAuditSink` durable HMAC-SHA256-chained JSON Lines audit file with verification, 0600 creation, fail-closed writes, redacted `Secret` key, and atomic `rotate_key` re-signing; bounded `BatchedAuditSink`/`AuditBatchWorker` batching with fallback and optional `audit-forward` `HttpAuditForwarder`; optional `redis-auth` feature: `RedisSessionStore`, `RedisRefreshTokenStore`, `RedisApiKeyStore`, `RedisMfaChallengeStore`, `RedisRecentAuth`, and `RedisLoginLimiter` (hashed records, atomic Lua touch/consume/revoke/family-session/MFA operations, Redis-time lockout, prefix-scoped keys for multi-instance deployments); optional `postgres-auth` feature: SeaORM-backed `PostgresSessionStore`, `PostgresRefreshTokenStore`, `PostgresApiKeyStore`, `PostgresMfaChallengeStore`, `PostgresRecentAuth`, and `PostgresLoginLimiter` reusing `sefir-data`'s SeaORM connection with embedded schema (`ensure_auth_schema`/`AUTH_SCHEMA_SQL`, advisory-locked schema creation) and atomic conditional-update/delete-returning/advisory-lock operations; store `purge_expired[_at]` cleanup methods; async `RecentAuthStore`/`LoginThrottle`/`MfaChallengeStore` traits and `MfaChallengeService` (implemented by memory helpers plus Redis/PostgreSQL stores); `LoginLimiter`: hashed per-account failure lockout with bounded table |
| Operations | Structured request tracing via `tracing`, fresh `x-request-id` on every response, security headers on framework errors and caught panics, graceful shutdown on `Ctrl+C`/`SIGTERM`, `App::serve_listener` for ephemeral-port tests |
| Data (`sefir-data`, feature `data`) | SeaORM `Database` wrapping `DatabaseConnection` (PostgreSQL backend; `sea_orm` re-exported), `DatabaseConfig` pool/logging settings, advisory-locked async SQL migration runner with checksum tracking and single-transaction pending migrations, `Tx` per-request transaction extractor (commit explicit, rollback on drop), cursor pagination (`PageQuery`, `Cursor`, `Page<T>`), idempotency-key middleware with fingerprint/credential scoping, entry/byte budgets, and pluggable `IdempotencyStore` (`MemoryIdempotencyStore`, `PostgresIdempotencyStore`, and `RedisIdempotencyStore` behind `redis-data`; `App::idempotency(...)`), and `ETag`/`Preconditions` (`If-Match`/`If-None-Match`) helpers |
| Observability (`sefir-observe`, feature `observe`, optional `otel`) | `App::observe(ObserveConfig::new())` mounts `GET /metrics` (Prometheus text: request counts, in-flight gauge, latency histogram, custom counters/gauges with a 10,000-series cardinality cap and dropped counter), `GET /healthz` liveness, and `GET /readyz` readiness with pluggable async `HealthCheck`s returning `503` status/per-check results when unhealthy (failure details are logged server-side and omitted unless `expose_check_details(true)` is explicitly enabled). Optional `otel` feature adds OTLP/HTTP JSON metrics and trace export (`OtelConfig`/`OtelExporter` to `/v1/metrics` and `/v1/traces`), W3C `traceparent` propagation/response headers, `OtelTraceBuffer`, and mock-collector tests |
| CLI (`sefir-cli`, binary `sefir`) | `new` (`minimal`/`rest`/`production` templates, optional `--sefir-path`), `dev`, `routes` (source scanning, table/JSON), `openapi` (fetch/pretty-print), `doctor`, `keygen` |
| Testing | In-memory `sefir::test::TestClient` that runs the full router, middleware, docs, and Problem Details without binding a socket; `trybuild` compile-fail tests for macro diagnostics |
| Features | `openapi` (default), `docs` (default, requires `openapi`), `auth` (default), and optional `client` (SSRF-safe outbound HTTP), `oidc`, `mcp` (read-only MCP endpoint), `data`, `observe`, `otel` (OTLP export/trace propagation), `redis` (shared rate limiter), `redis-auth` (Redis auth stores), `redis-data` (Redis shared idempotency store), `audit-forward` (HTTP batched audit forwarding), and `postgres-auth` (PostgreSQL/SeaORM auth stores). Building with `default-features = false` drops non-default dependencies, and without `openapi` route handlers may use DTOs that only derive `Deserialize` |
| Examples | `examples/hello` and `examples/todo` (core CRUD/validation/OpenAPI/docs), `examples/secure-api` (login with per-account lockout, MFA ceremony, sessions, CSRF, refresh rotation + linked-session revocation, admin APIs/API keys, RBAC, ownership, audit log, rate limiting, an embedded bilingual (English/Turkish) Vite/React/Tailwind/shadcn-style admin panel template at `/admin` with recent-auth-gated user CRUD dialogs and paginated admin APIs, a read-only `/mcp` endpoint, and optional `REDIS_URL`/`app_with_redis` shared auth stores) with end-to-end tests, browser smoke script, and curl walkthrough, plus `examples/production` (PostgreSQL/SeaORM durable session/refresh/API-key/MFA-challenge stores, shared recent-auth and login throttle via Redis when `REDIS_URL` is set or PostgreSQL otherwise, HMAC-chained audit file, scheduled expired-record cleanup, optional Redis rate limiter, security preflight, metrics/health, Docker Compose) |
| Hardening groundwork | Fuzz target sources in `fuzz/`, Criterion in-memory baseline in `docs/benchmarks/v0.1-in-memory.md`, release checklist in `docs/release-checklist.md` |

### Cargo features

```toml
# Default features: openapi, docs, auth.
sefir = "0.1"

# Without auth (smaller dependency tree):
sefir = { version = "0.1", default-features = false, features = ["openapi", "docs"] }

# Or drop OpenAPI/docs generation entirely:
sefir = { version = "0.1", default-features = false }

# Add the SSRF-safe outbound HTTP client:
sefir = { version = "0.1", features = ["client"] }

# Add the OIDC Authorization Code + PKCE client (enables SafeHttpClient too):
sefir = { version = "0.1", features = ["oidc"] }

# Add the read-only MCP endpoint for AI coding assistants (requires openapi):
sefir = { version = "0.1", features = ["mcp"] }

# Add database helpers (SeaORM connection, transactions, pagination, idempotency, ETag):
sefir = { version = "0.1", features = ["data"] }

# Add Prometheus metrics and health endpoints:
sefir = { version = "0.1", features = ["observe"] }

# Add the Redis-backed shared rate limiter:
sefir = { version = "0.1", features = ["redis"] }

# Add Redis-backed session/refresh/API-key stores (requires auth):
sefir = { version = "0.1", features = ["redis-auth"] }

# Add a Redis-backed shared idempotency store (requires data):
sefir = { version = "0.1", features = ["redis-data"] }

# Add PostgreSQL/SeaORM-backed session/refresh/API-key stores (requires auth):
sefir = { version = "0.1", features = ["postgres-auth"] }
```

With `default-features = false`, `App::openapi` and `App::docs` do not exist;
`routes![...]` still works, `status = ...` still applies, and OpenAPI schema
generation (including the `Schema` bound on extractor DTOs) is omitted at macro
expansion time. Use `features = ["openapi"]` to keep the JSON spec without the
interactive docs page. The `client` feature adds `reqwest` + rustls and exposes
`SafeHttpClient`, `SafeHttpError`, `SafeResponse`, and `is_public_ip` through
the prelude and crate root.

## MCP endpoint for AI coding assistants

Enable the optional `mcp` feature (implies `openapi`) and mount the read-only
Model Context Protocol endpoint:

```rust
use sefir::prelude::*;

let app = App::new()
    .routes(routes![/* handlers */])
    .openapi("My API", "1.0.0")
    .mcp(McpConfig::new().server_name("My API (dev)")); // POST /mcp
```

`examples/secure-api` mounts it at `http://127.0.0.1:3000/mcp`. Point any MCP
Streamable HTTP client (Claude Code, Cursor, Codex, ...) at that URL; a generic
`.mcp.json` entry looks like:

```json
{
  "mcpServers": {
    "sefir": { "type": "http", "url": "http://127.0.0.1:3000/mcp" }
  }
}
```

- **Tools:** `list_routes` (filters: `include_hidden`, `tag`, `method`),
  `get_route` (parameters, request/response schemas, body limit, security),
  `get_openapi` (OpenAPI 3.1 JSON), `framework_info` (features/conventions).
- **Resources:** `sefir://routes`, `sefir://openapi`, `sefir://framework`
  (Markdown guide). **Prompt:** `sefir_route_guide` (optional `task`).
- **Transport:** JSON-RPC 2.0 over `POST` with `application/json` responses
  (`Cache-Control: no-store`); notifications such as
  `notifications/initialized` return `202`. No SSE stream is offered, so `GET`
  returns Problem Details `405`.
- **Quick check:**

  ```bash
  curl -s http://127.0.0.1:3000/mcp \
    -H 'content-type: application/json' \
    -H 'accept: application/json, text/event-stream' \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
  ```

- **Optional bearer token:** `McpConfig::new().bearer_token("...")` requires
  `Authorization: Bearer <token>` (constant-time comparison) on every MCP
  request; missing/wrong tokens return `401 unauthorized` Problem Details with
  `WWW-Authenticate: Bearer`. Configure the same header in your MCP client.
  `Debug` redacts the token. The MCP smoke test against `secure-api` uses no
  token for easy local use.
- **Built-in RBAC authorizer:** with the `auth` feature enabled by default,
  `McpRbacAuthorizer::new(auth_service, rbac)` authenticates API keys, JWTs, or
  session cookies via `AuthService` and requires `mcp:access` plus explicit
  per-operation permissions (`mcp:tools:list`, `mcp:tool:<name>`,
  `mcp:resources:list`, `mcp:resource:<uri>`, `mcp:prompts:list`,
  `mcp:prompt:<name>`, and `mcp:routes:hidden` when hidden-route metadata is
  enabled). Credential scopes matching a permission also count. Override any
  target with `tool_permission` / `resource_permission` / `prompt_permission`;
  decisions emit `mcp_access_allowed` / `mcp_access_denied` audit events.
  Cookie-authenticated POSTs still require `X-CSRF-Token`.
- **Custom authorizer hook:** implement `McpAuthorizer` (async
  `authorize(&HeaderMap, &McpOperation<'_>)`) and pass it with
  `McpConfig::new().authorizer(...)` to enforce application policy before
  JSON-RPC dispatch. Rejected requests return the returned `ApiError` with
  `Cache-Control: no-store`; static bearer-token checks still run first.
- **Hidden-route policy:** routes marked `hidden` are denied by default:
  `list_routes(include_hidden=true)` returns a tool error, `get_route` treats
  the route as absent, and `sefir://routes` filters it out. Set
  `McpConfig::allow_hidden_routes(true)` only with a distinct
  `mcp:routes:hidden` permission (or custom authorizer policy).
- **Safety and client compatibility:** the endpoint is read-only metadata. It
  never executes handlers, never reads application state, and returns no
  secrets. It is meant for local development or an internally protected
  deployment: `App::validate_production()` flags `.mcp(...)` unless
  `McpConfig::allow_in_production(true)` is set explicitly (pair it with edge
  auth, network policy, or a separate internal listener). Standard security
  middleware limits (including body limits, timeouts, rate limiting, and
  Problem Details `413`) still apply; deeply nested JSON is rejected by the
  parser recursion limit. See
  [ADR-0013](docs/adr/0013-mcp-endpoint.md),
  [ADR-0023](docs/adr/0023-mcp-rbac-and-hidden-route-policy.md), and the
  [MCP client compatibility matrix](docs/mcp-client-compatibility.md).

### Rust development MCP server (`rust-mcp-server`)

The repository root `.mcp.json` (also copied to
`examples/secure-api/.mcp.json`) configures the third-party
[`rust-mcp-server`](https://github.com/Vaiz/rust-mcp-server) alongside Sefir's
endpoint, giving AI clients cargo/rustc/rustup tools for this workspace:

```bash
cargo install rust-mcp-server
```

```json
{
  "mcpServers": {
    "rust-mcp-server": {
      "type": "stdio",
      "command": "rust-mcp-server",
      "args": ["--workspace", "."]
    }
  }
}
```

`rust-mcp-server` is optional developer tooling, not part of Sefir's runtime.
It exposes mutating Rust development commands (`cargo add`/`remove`/`update`,
`rustup` toolchain changes, and similar tools) with your OS user's privileges;
connect it only to trusted MCP clients and restrict tools with
`--disable-tool <name>` if needed. It defaults to stdio; its optional
`--features http` mode binds localhost without TLS or authentication.

## Authentication quick tour

```rust
use std::time::Duration;
use sefir::prelude::*;

// Password hashing (Argon2id, OWASP-minimum parameters enforced).
let hasher = PasswordHasher::default();
let password_hash = hasher.hash_password("correct horse battery staple")?;
let ok = hasher.verify_or_dummy("supplied", Some(&password_hash));

// Sessions: secure __Host- cookie by default; use for_local_development() only locally.
let sessions = SessionManager::in_memory(SessionConfig::default())?;
let issued = sessions.create("user-1", vec!["member".to_owned()], vec![]).await?;
let set_cookie = sessions.set_cookie_header(&issued.session_token)?;
// Give issued.csrf_token to the client; require it in `X-CSRF-Token` on unsafe methods.

// API keys: raw key is returned once, only a hash is stored.
let api_keys = ApiKeyManager::in_memory();
let issued_key = api_keys.issue("service-1", vec!["member".to_owned()], vec!["todos:read".to_owned()]).await?;

// JWT: asymmetric only, pinned algorithms, JWKS with explicit kid/alg.
let verifier = JwtVerifier::from_jwks(jwt_config, &jwks_json_from_your_idp)?;
let auth = AuthService::new()
    .with_sessions(sessions)
    .with_api_keys(api_keys)
    .with_jwt(verifier);

let rbac = Rbac::new().grant("member", "todos:write");
let app = App::new().state(rbac).auth(auth).routes(routes![/* handlers */]);

#[post("/todos", tag = "todos")]
async fn create_todo(user: AuthUser, State(rbac): State<Rbac>) -> ApiResult<Json<&'static str>> {
    user.require_permission(&rbac, "todos:write")?;
    // For resource updates: user.require_subject(resource.owner_id)?;
    Ok(Json("created"))
}
```

OIDC login (feature `oidc`): build an `OidcClient` with
`OidcClient::builder().issuer(...).client_id(...).client_secret(...).redirect_uri(...).http(SafeHttpClient::new())`.
Call `begin_login()` to get an authorization URL and a redacted
`OidcLoginTransaction`; store that transaction (short-lived HttpOnly cookie or
server-side store), redirect the browser, then on callback call
`complete_login(code, state, &transaction)` and delete the transaction. The
client validates discovery issuer, PKCE S256, token endpoint, ID-token
signature/claims, nonce, azp, and at_hash (for RS/PS/ES). See
[ADR-0008](docs/adr/0008-oidc-authorization-code-pkce.md).

Credential precedence: `Authorization: Bearer ...` is authoritative (`sfk_...`
values are API keys, everything else is verified as a JWT). Without that
header, the session cookie is read. Invalid bearer tokens never fall back to a
cookie. Session-authenticated unsafe methods require `X-CSRF-Token`; API keys
and JWTs do not, because they are not ambient cookie credentials. See
[ADR-0007](docs/adr/0007-authentication-model.md) for the full model and its
current limits.

Status codes from route attributes apply to handlers that return `200 OK`
(the normal `Json<T>` case). Error responses and handlers that explicitly
return another status (such as `204 No Content`) keep their own status.

## Not yet implemented

These are planned, not forgotten. Track them in [ROADMAP.md](ROADMAP.md):

- Remaining v0.2 work: ZAP baseline, scheduled fuzz evidence, and load/soak
  evidence. Production preflight covers security, auth sessions/JWT/audit,
  docs/MCP, `DebugSettings`, readiness-detail exposure, and OTLP endpoint TLS;
  request decompression is intentionally not implemented and non-identity
  `Content-Encoding` requests are rejected with `415`. The Redis rate limiter
  has unit tests and an opt-in live integration test (`REDIS_URL`) run in CI.
- Remaining `sefir-auth` work (v0.3): a built-in MFA login helper beyond the
  `secure-api` example (durable KMS/secret-manager key lifecycle and rotation
  for `TotpSecretCipher`, shared recent-auth storage for multiple instances),
  wiring shared Redis recent-auth/login-throttle traits into the example/admin
  panel, audit sink key rotation/batched forwarding, provider refresh-token/back-channel
  logout handling, OIDC application callback routes with live provider tests,
  and the full auth attack matrix / mutation-testing gate.
  Route-level `security = "bearer"` still only documents OpenAPI metadata;
  enforcement comes from `AuthUser` extractors.
- Remaining v0.4 work: PostgreSQL/Redis integration tests under load, and
  OpenTelemetry export (Prometheus metrics, structured logs, and health
  endpoints are implemented).
- Remaining v0.5 work: mdBook guide is in `docs/book/` but is not yet built in
  CI and every documentation code block is not yet tested; no network
  benchmarks yet.
- First real crates.io publication (the GitHub organization, domain, trusted
  publishing, and dependent-crate dry runs are still pending).
- Independent security review before 1.0.

Known v0.1 limitations are listed in
[docs/security/threat-model.md](docs/security/threat-model.md), including:
derives do not support generic or recursive DTOs or `#[serde(flatten)]` yet;
`range` compares through `f64` (avoid bounds near 2^53 for 64-bit integers);
optional fields are documented with `anyOf` and `null`; the docs page loads
Scalar from a CDN; and docs routes have no access control of their own, so
exposing them is an explicit developer choice.

## Security baseline

`App::new()` already applies [`Security::default()`](crates/sefir-security/src/lib.rs):
security headers, URI/header/body limits, a 30-second timeout, and panic
catching. Harden for a real deployment with an explicit policy:

```rust
use std::time::Duration;
use sefir::prelude::*;

let security = Security::new()
    .allowed_hosts(["api.example.com"])
    .cors(
        Cors::new()
            .allow_origin("https://app.example.com")
            .allow_methods(["GET", "POST"])
            .allow_headers(["authorization", "content-type"]),
    )
    .trusted_proxies(["10.0.0.0/8"]) // only if these really are your proxies
    .max_body_bytes(256 * 1024)
    .max_concurrency(1_024)
    .request_timeout(Duration::from_secs(15))
    .rate_limit(RateLimit::new(600, Duration::from_secs(60)));

let app = App::new().security(security).routes(routes![/* ... */]);

// In production, fail closed on weak configuration before serving:
app.validate_production()?;
```

Important properties of this first security slice:

- Rejections are RFC 9457 Problem Details (`invalid_host`, `rate_limited`,
  `overloaded`, `request_timeout`, `uri_too_long`, `headers_too_large`,
  `cors_origin_denied`, `cors_method_denied`, `cors_headers_denied`).
- Security headers are applied to successes, framework errors, middleware
  rejections, and caught panics.
- Rate limiting uses the direct peer address. Only when that peer is inside
  `trusted_proxies` does the middleware parse `X-Forwarded-For` (right to left,
  skipping trusted hops) for the client address. Spoofed values prepended by a
  client cannot rotate the bucket; malformed chains fall back to the proxy
  address. RFC 7239 `Forwarded` is not parsed.
- CORS is deny-by-default; wildcard origin and credentials cannot be combined
  (the builder panics at startup), and wildcard request headers are rejected.
- HSTS is emitted only when the middleware considers the request HTTPS: an
  HTTPS URI, `assume_https(true)`, or — for a trusted direct proxy — exactly one
  `X-Forwarded-Proto: https` value. Multi-hop or repeated values are ignored.
- `SafeHttpClient` (feature `client`) resolves the destination once, rejects
  any non-public answer, pins the verified address for the connection, and
  repeats every check for each redirect hop. `allow_private_networks(true)` and
  `allow_http(true)` are explicit, security-sensitive opt-outs.
- Individual routes can tighten or raise the body limit with
  `#[post("/imports", body_limit = 65_536)]`; the value overrides
  `Security::max_body_bytes` for that route only and applies to body-consuming
  extractors such as `Json<T>`.

## Workspace layout

```text
crates/
  sefir/          facade: App, TestClient, prelude, re-exports
  sefir-auth/     passwords, JWT/JWKS, sessions + CSRF, API keys, RBAC extractors
  sefir-core/     extractors, errors, validation, schemas, route metadata
  sefir-macros/   route attributes and Validate/Schema derives
  sefir-openapi/  OpenAPI 3.1 document builder and docs HTML
  sefir-security/ security headers, CORS, host checks, limits, rate limiting
  sefir-data/     SeaORM connections, migrations, transactions, pagination, idempotency, ETag
  sefir-observe/  Prometheus metrics, liveness and readiness endpoints
  sefir-cli/      `sefir` CLI and embedded project templates
examples/
  hello/          minimal validated endpoint
  todo/           in-memory CRUD with end-to-end tests
  secure-api/     login, MFA, sessions, CSRF, refresh rotation, RBAC, ownership,
                  audit, admin APIs, embedded admin UI (`admin/`), MCP endpoint
  production/     PostgreSQL + optional Redis, session auth, security preflight,
                  metrics/health, Docker Compose
branding/         Sefir icon (SVG master + PNG avatar sizes)
docs/
  adr/            architecture and policy decisions
  book/           mdBook guide
  security/       threat model and security notes
```

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) and
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) first. Security issues must be
reported privately as described in [SECURITY.md](SECURITY.md), never in a
public issue.

Quick local checks:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo audit
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. Unless you explicitly state
otherwise, any contribution intentionally submitted for inclusion in Sefir
shall be dual licensed as above, without any additional terms or conditions.
