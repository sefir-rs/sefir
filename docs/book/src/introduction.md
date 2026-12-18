# Sefir

Sefir is a secure-by-default, FastAPI-style web API framework for Rust. It
combines attribute macros (`#[get("/todos/{id}")]`), explicit `routes![...]`
registration, derive-based validation and OpenAPI 3.1 schemas from one set of
`#[validate(...)]` rules, RFC 9457 Problem Details errors, and a layered
authentication/security toolkit.

The framework is pre-1.0 and experimental. See `ROADMAP.md` and
`SECURITY.md` in the repository for the current release gates.

Crates:

- `sefir` — facade: `App`, prelude, `TestClient`, MCP endpoint, feature gates
- `sefir-core` — extractors, errors, validation, schemas, route metadata
- `sefir-macros` — route attributes and `Validate`/`Schema` derives
- `sefir-openapi` — OpenAPI 3.1 document builder and Scalar docs page
- `sefir-security` — headers, CORS, limits, host checks, rate limiting,
  trusted proxies, `ClientIp`, SSRF-safe HTTP client, Redis rate limiter
- `sefir-auth` — passwords, JWT/JWKS, sessions + CSRF, API keys, RBAC,
  refresh rotation, audit hooks, OIDC PKCE, MFA helpers
- `sefir-data` — SeaORM connections, migrations, transactions, cursor pagination,
  idempotency keys, ETag preconditions
- `sefir-observe` — Prometheus metrics, liveness, readiness
- `sefir-cli` — `sefir` binary with `new`, `dev`, `routes`, `openapi`,
  `doctor`, `keygen`
