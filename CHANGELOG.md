# Changelog

All notable changes to Sefir are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
While Sefir is in `0.x`, minor releases may contain breaking changes.

## [Unreleased]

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

### Changed

- `App::into_router` now applies security, panic-catching, and body-limit
  layers in addition to request-ID and tracing layers. Default security
  headers are added to every response.
- Workspace MSRV is Rust 1.89 (verified in CI and locally), set by the resolved
  dependency floor.

### Fixed

- Route `status = ...` options now set the runtime success status for handlers
  that return `200 OK`; error responses and explicit non-200 statuses are left
  unchanged.

## [0.1.0] - not yet published

### Added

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
