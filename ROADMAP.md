# Roadmap

Sefir ships in small, gated releases. The detailed engineering plan lives with
the maintainers; this file is the public summary. Dates are deliberately absent:
a phase ends when its gate is met, not when a calendar says so.

## v0.1 — Typed core (current, experimental)

**Goal:** make the core developer experience real and prove it end to end.

- [x] Workspace, licenses, ADRs, threat model, governance, security policy, CI.
- [x] Route attribute macros and explicit `routes![...]` registration.
- [x] Problem-Details-returning `Json`, `Path`, `Query`, `State`, and
      `Validated` extractors.
- [x] `Validate` and `Schema` derives from one set of `#[validate(...)]` rules.
- [x] Automatic OpenAPI 3.1 and opt-in Scalar docs page.
- [x] Request IDs, tracing layer, graceful shutdown, in-memory test client.
- [x] `examples/hello` and `examples/todo` with end-to-end tests.

**Still to close before calling v0.1 complete:**

- [ ] Compile-fail tests for route/validation macros (`trybuild`).
- [ ] Optional feature flags so OpenAPI/docs code can be excluded.
- [ ] A fuzz harness for JSON/query/path validation and URL handling.
- [ ] Publish dry-run and release checklist; benchmark baseline.

## v0.2 — Security baseline and HTTP hardening

- Security headers, CSP defaults, and HSTS only on HTTPS requests.
- Explicit-allowlist CORS; no wildcard with credentials.
- CSRF protection for cookie-authenticated unsafe methods.
- Host allowlist and trusted-proxy parsing that ignores spoofed
  `Forwarded` / `X-Forwarded-*` headers.
- Per-route body limits, decompression-bomb protection, header limits,
  timeouts, concurrency caps, and in-memory rate limiting with Redis adapter.
- Panic catching and normalized 500 responses.
- `SafeHttpClient` with SSRF protections (scheme allowlist, private/metadata IP
  blocking, DNS pinning, redirect re-validation, byte/time limits).
- Fail-closed production profile and `Secret<T>` redaction.
- Threat-model v2, ZAP baseline, nightly fuzzing, `cargo-deny` and policy gates.

**Gate:** HTTP-boundary, CORS/CSRF, limit, SSRF, and redaction attack suites
pass; no unaccepted ZAP findings; a week of clean nightly fuzzing.

## v0.3 — `sefir-auth`

- Argon2id password hashing calibrated at startup, constant-time verification,
  user-enumeration resistance, login rate limiting.
- JWT/JWKS with pinned algorithms, full claim validation, key rotation;
  opaque sessions with secure `__Host-` cookies, refresh rotation reuse
  detection, idle and absolute expiry.
- API keys stored as hashes, scoped and rotatable.
- OAuth2/OIDC authorization code + PKCE with state and nonce validation.
- RBAC/ABAC policy extractors and audit-event hooks.
- `examples/secure-api` combining ownership checks, CSRF, sessions, and rate
  limiting.

**Gate:** auth attack matrix (algorithm confusion, `alg:none`, forged `kid`,
stale tokens, audience mismatch, session fixation, CSRF, IDOR, refresh reuse,
credential stuffing) passes; mutation testing threshold on critical modules.

## v0.4 — Data and production operations

- `sefir-data`: SQLx pools (Postgres default; MySQL/SQLite by feature),
  transaction extractor, migration workflow, cursor pagination, idempotency
  keys, ETag/`If-Match`.
- `sefir-observe`: Prometheus and OpenTelemetry metrics, structured logs,
  readiness/liveness endpoints.
- `examples/production` with Postgres, Redis, and Docker Compose.

**Gate:** real-database/Redis integration tests; graceful shutdown and
connection-leak tests under load; idempotency and pagination race tests.

## v0.5 — Developer tools and documentation

- CLI: `new`, `dev`, `routes`, `openapi`, `doctor`, `keygen`.
- Project templates: minimal, REST + Postgres + auth, production.
- mdBook guide, security cookbook, migration notes from FastAPI and Axum.
- Every documentation code block tested.

**Gate:** a new user can go from README to a running documented API in under
five minutes on a clean machine or container.

## v1.0 — Stability

- Public API freeze, naming and consistency audit, `cargo-semver-checks`.
- Independent security review (if resourced; otherwise the release is clearly
  labelled as unaudited).
- Long-running fuzz/soak tests, performance and latency budgets with published
  methodology.
- SBOM, signed tags/releases, trusted publishing, support-window policy.

**Gate:** no open critical/high security findings; complete evidence for all
security controls; no unresolved API breakage; release dry-run succeeds.

## After 1.0

Semester-paced minor releases with predictable deprecation windows, security
backports for the latest two minor lines, community RFCs, and optional official
modules (jobs, advanced cache, webhooks, extended MFA) without destabilizing
the core.
