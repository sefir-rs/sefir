# Sefir

**Secure-by-default, FastAPI-style APIs in Rust.**

Sefir (Turkish for *envoy* or *messenger*) is an open-source web API framework
that pairs attribute-based route definitions and automatic OpenAPI 3.1 docs
with Rust's type safety, Tokio's async runtime, and RFC 9457 Problem Details.

> **Project status: pre-1.0, experimental.** The API is unstable and the
> project has **not** been independently audited. The v0.2 HTTP security
> baseline is partly in place: security headers, CORS, limits, timeouts, rate
> limiting, panic catching, trusted-proxy handling, an optional SSRF-safe
> outbound client, `Secret<T>`, and an initial production preflight. Still
> missing: authentication/authorization, CSRF protection, per-route limits,
> shared rate-limit storage, and a complete fail-closed production profile.
> Do not expose a Sefir app directly to the public internet yet. See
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
  observability, and CLI crates arrive as separately versioned pieces.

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
| Extraction | Problem-Details-returning `Json<T>`, `Validated<Json<T>>`, `Validated<Query<T>>`, `Query<T>`, `Path<T>`, and type-indexed `State<T>` |
| Validation | `#[derive(Validate)]` with `length(min, max)`, `range(min, max)`, `email`, and `skip`; nested structs, `Option<T>`, and `Vec<T>` validation; paths follow serialized field names |
| Schemas & docs | `#[derive(Schema)]` sharing `#[validate(...)]` rules; OpenAPI 3.1 JSON at `/openapi.json`; opt-in Scalar docs page via `.docs("/docs")` |
| Errors | RFC 9457 `application/problem+json`; consistent 400/405/413/415/422/500 mapping; 404 and 405 fallbacks; `ApiError::internal_from` keeps internal details out of responses |
| Security (`sefir-security`) | On by default: CSP `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, restrictive `Permissions-Policy`, COOP/CORP; 8 KiB URI, 100-header / 8 KiB header-value, 2 MiB body limit; 30 s request timeout; panic catching into sanitized `500` Problem Details. Opt-in: host allowlist, explicit-allowlist CORS (wildcard + credentials rejected), concurrency cap, rate limiting, HSTS, trusted-proxy CIDRs (right-to-left `X-Forwarded-For`, single-value `X-Forwarded-Proto`). Feature `client`: `SafeHttpClient` with SSRF protections |
| Secrets & production preflight | `Secret<T>` redacts `Debug`/`Display`/`Serialize` and zeroizes on drop; `App::validate_production()` refuses an empty host allowlist, disabled timeout, or enabled interactive docs (initial check, not a full audit) |
| Operations | Structured request tracing via `tracing`, fresh `x-request-id` on every response, security headers on framework errors and caught panics, graceful shutdown on `Ctrl+C`/`SIGTERM`, `App::serve_listener` for ephemeral-port tests |
| Testing | In-memory `sefir::test::TestClient` that runs the full router, middleware, docs, and Problem Details without binding a socket; `trybuild` compile-fail tests for macro diagnostics |
| Features | `openapi` (default), `docs` (default, requires `openapi`), and `client` (optional SSRF-safe outbound HTTP). Building with `default-features = false` drops the `sefir-openapi` dependency and lets route handlers use DTOs that only derive `Deserialize` |
| Examples | `examples/hello` and `examples/todo`, with end-to-end tests for CRUD, validation, error mapping, OpenAPI, and docs |
| Hardening groundwork | Fuzz target sources in `fuzz/`, Criterion in-memory baseline in `docs/benchmarks/v0.1-in-memory.md`, release checklist in `docs/release-checklist.md` |

### Cargo features

```toml
# Keep default features for automatic validation errors and OpenAPI docs.
sefir = "0.1"

# Or drop OpenAPI/docs generation entirely:
sefir = { version = "0.1", default-features = false }

# Add the SSRF-safe outbound HTTP client:
sefir = { version = "0.1", features = ["client"] }
```

With `default-features = false`, `App::openapi` and `App::docs` do not exist;
`routes![...]` still works, `status = ...` still applies, and OpenAPI schema
generation (including the `Schema` bound on extractor DTOs) is omitted at macro
expansion time. Use `features = ["openapi"]` to keep the JSON spec without the
interactive docs page. The `client` feature adds `reqwest` + rustls and exposes
`SafeHttpClient`, `SafeHttpError`, `SafeResponse`, and `is_public_ip` through
the prelude and crate root.

Status codes from route attributes apply to handlers that return `200 OK`
(the normal `Json<T>` case). Error responses and handlers that explicitly
return another status (such as `204 No Content`) keep their own status.

## Not yet implemented

These are planned, not forgotten. Track them in [ROADMAP.md](ROADMAP.md):

- Remaining v0.2 work: CSRF protection, Redis/shared rate-limit storage,
  multipart/streaming upload limits, RFC 7239 `Forwarded` parsing, a client-IP
  extension for handlers, ZAP/fuzz automation, and a more complete fail-closed
  production profile (it currently checks only host allowlist, timeout, and
  docs; auth secrets do not exist yet). Request decompression is not
  implemented, so there is no compressed-body path yet.
- `sefir-auth`: Argon2id passwords, JWT/JWKS, sessions, API keys, OAuth2/OIDC,
  RBAC/ABAC, and audit events. `security = "bearer"` currently only documents
  the requirement in OpenAPI; it does **not** enforce authentication.
- `sefir-data`: SQLx pools, transactions, migrations, pagination, idempotency
  and ETag helpers; Redis adapters.
- `sefir-observe`: Prometheus/OpenTelemetry metrics and health endpoints.
- CLI (`new`, `dev`, `routes`, `openapi`, `doctor`, `keygen`), templates,
  nightly fuzz jobs, network benchmarks, and the mdBook guide.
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
  sefir-core/     extractors, errors, validation, schemas, route metadata
  sefir-macros/   route attributes and Validate/Schema derives
  sefir-openapi/  OpenAPI 3.1 document builder and docs HTML
  sefir-security/ security headers, CORS, host checks, limits, rate limiting
examples/
  hello/          minimal validated endpoint
  todo/           in-memory CRUD with end-to-end tests
docs/
  adr/            architecture and policy decisions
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
