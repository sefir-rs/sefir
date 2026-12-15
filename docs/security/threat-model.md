# Sefir Threat Model (v0.1)

- **Version:** 1.0 (v0.1.0 core)
- **Last updated:** 2026-12-15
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
terminating reverse proxy or load balancer. v0.1 has no TLS listener, no HSTS,
and no trusted-proxy configuration, so TLS and hop-by-hop hardening are the
operator's responsibility today.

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
 │ 2. tracing layer                                                      │
 │ 3. router: method/path match, 404/405 fallbacks                       │
 │ 4. extractors: Json / Validated / Query / Path / State               │
 │       └─ structural parsing, body limit, Validate rules              │
 │ 5. handler → application state (SefirState) and business logic        │
 │ 6. response: Json / NoContent / ApiError → Problem Details            │
 └───────────────────────────────────────────────────────────────────────┘
       │
       ▼
 logs (server-side only)     optional docs routes (/openapi.json, /docs)
```

The main boundary is between untrusted request data and typed handler inputs.
A second boundary is between internal error detail (logs) and client-visible
Problem Details. A third, currently unimplemented, boundary is between an
authenticated principal and the resources a handler acts on.

## 4. Threat analysis and control status

Status values: **Implemented** (in v0.1, tested), **Partial** (some protection
exists but gaps remain), **Planned** (not present; scheduled).

| # | Threat | Current controls (v0.1) | Status | Planned controls |
|---|---|---|---|---|
| 1 | **Broken object-level authorization (BOLA/IDOR)** — user A reads or modifies user B's resource | Typed `Path`/`Query`/`Json` extraction; no automatic data access. Examples only handle in-memory todos. | Planned (v0.3) | `AuthUser` and policy/capability extractors, default-deny templates, ownership tests in `secure-api`, route policy checklist |
| 2 | **Broken authentication** — credential stuffing, token forgery, session fixation | No authentication module exists, so there is no framework auth code to misconfigure. `security = "bearer"` only documents OpenAPI metadata. | Planned (v0.3) | Argon2id calibration, constant-time verification, enumeration-resistant responses, login throttling, JWT algorithm pinning and claim validation, `kid` allowlist with JWKS rotation, hashed opaque sessions, refresh rotation with reuse detection, `__Host-` cookie attributes |
| 3 | **Broken object property-level authorization / mass assignment** — client sets `is_admin`, `owner_id`, `role` | Handlers receive typed DTOs; fields that do not exist on the DTO cannot be assigned. `#[serde(deny_unknown_fields)]` and the matching `additionalProperties: false` schema are easy to enable and used in the Todo example's input DTOs. Output DTOs are separate types in examples. | Partial | Strict DTO mode in templates and docs; derive-generated redaction helpers; tests that extra fields are rejected |
| 4 | **Unrestricted resource consumption** — huge JSON, slow bodies, many concurrent requests, expensive validation | Axum's default request body limit (2 MiB) applies to `Json` extraction; failing bodies return `413 payload_too_large` as Problem Details. Derived `length`/`range` rules bound accepted values. No rate limiting, concurrency cap, or per-route limits. | Partial | Configurable per-route body/multipart limits, byte and time limits, header/URI limits, handler timeouts, concurrency caps, in-memory + Redis rate limiting, decompression-bomb ratio limits, pagination caps |
| 5 | **Broken function-level authorization** — calling admin endpoints directly | No authorization layer yet; routes exist wherever mounted. | Planned (v0.3) | Explicit `Can(...)`/policy extractors, role/permission matrix tests, default-deny route groups, OpenAPI security requirements aligned with enforcement |
| 6 | **Unrestricted sensitive business flows** — repeated coupon use, credential stuffing, spam | Typed input validation; no business-flow controls in the framework. | Planned (v0.3+) | Idempotency keys (v0.4), strict per-route rate limits, one-time tokens, anti-automation hooks, example flow limits |
| 7 | **Server-side request forgery (SSRF)** — server fetches attacker-chosen URL | No outbound HTTP helper exists in v0.1. | Planned (v0.2) | `SafeHttpClient`: http/https only, resolve and reject loopback/private/link-local/metadata ranges (including IPv4-mapped IPv6), pin resolved IP to prevent DNS rebinding, re-validate redirects, response size/time limits, webhook signature helper |
| 8 | **Security misconfiguration** — verbose errors, permissive CORS, missing headers, exposed docs, spoofed proxy headers | Problem Details for all framework errors; `internal_from` hides internal detail; `x-request-id` from clients is stripped; docs are opt-in; `.env` is not loaded automatically; no Server version banner from Sefir. No CORS, CSRF, CSP/security headers, host allowlist, or proxy trust handling yet. | Partial | Production profile that refuses weak config, security headers, explicit-origin CORS (never `*` with credentials), CSRF defenses, host allowlist, trusted-proxy CIDR handling, fail-closed checks |
| 9 | **Improper inventory management** — undocumented or forgotten endpoints, stale versions | OpenAPI 3.1 is generated from registered routes, hidden routes can be excluded, docs can be disabled by not calling `.docs(...)`, test client can enumerate registered routes only through code. | Partial | CLI route listing, deprecation/sunset headers, spec-vs-router contract test, API versioning helpers |
| 10 | **Unsafe consumption of external services** — trusting oversized or malicious upstream responses | No outbound client in v0.1. | Planned (v0.2+) | Bounded `SafeHttpClient`, schema-validated upstream DTOs, webhook HMAC/timestamp/replay window helpers |
| A | **Injection** — SQL, path traversal, header/CRLF injection, XSS through API responses | Strongly typed DTOs; `Json<T>` and `Path<T>` reject malformed values; `ApiError` writes JSON via Serde, not string concatenation; email validation rejects whitespace/control characters. No database layer yet, no file-serving helper yet. | Partial | SQLx-only helpers with parameterized queries, traversal-safe signed file responses, response-header validation, ReDoS-safe custom validation rules |
| B | **Information disclosure through errors** — SQL, paths, secrets in responses | `ApiError::internal_from` logs the source and returns "An unexpected error occurred."; tests assert secrets do not appear; 404/405/extractor errors reveal no internals. Serialization failures during `Json` response conversion also go through `internal_from`. | Implemented (for covered paths) | Panic-catching layer, log redaction for future `Secret<T>` and auth modules, review of every new reject path |
| C | **Log injection and correlation spoofing** | Client-supplied `x-request-id` is removed before a fresh UUID is generated and propagated. Request tracing is structured. | Implemented | Configurable trusted-proxy request IDs for operators who terminate at a trusted gateway; log field redaction |
| D | **Panic or crash** | No panic-catching layer. Tokio isolates task panics, but the client may receive a dropped connection without Problem Details. | Planned (v0.2) | Catch-panic middleware returning sanitized `500` Problem Details and logging the panic; no `unwrap`/`expect` on request-driven paths |
| E | **Cross-site request forgery / cross-origin reads** | No cookie-authenticated sessions exist yet, so there is no session CSRF surface in the framework. Docs routes and JSON endpoints are readable cross-origin only according to browser rules; no CORS headers are emitted, so browsers block cross-origin reads. | Planned (v0.2) | Explicit-allowlist CORS, Origin/Sec-Fetch-Site checks plus session-bound CSRF tokens for cookie-auth unsafe methods |
| F | **Denial of service via algorithmic complexity** | `length` limits bound string/collection validation work; no user-supplied regex rule exists. JSON nesting and decompression limits still depend on Axum defaults and absence of request decompression. | Partial | Depth limits for JSON, decompression-bomb protection, fuzzing, timeouts |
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

## 6. Known gaps in v0.1 (explicit risk acceptance)

- **Not internet-ready:** missing CORS, CSRF, security headers, rate limits,
  timeouts, host checks, and proxy handling. Use only behind a hardened proxy
  or in local/development environments.
- **No authentication or authorization enforcement.** Adding `security =
  "bearer"` to a route documents intent but protects nothing.
- **Docs UI dependency:** the HTML page loads a script from jsDelivr. Operators
  who enable docs should add a CSP or wait for self-hosted assets.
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
- **Body limit:** 2 MiB default applies to JSON extraction in v0.1; there is
  no per-route override yet, and streaming multipart is not implemented.
- **Request ID:** always server-generated. Legitimate upstream gateway IDs are
  not preserved yet.
- **Panic safety:** handler panics are not normalized to Problem Details.
- **No independent audit:** no external review has been performed.

## 7. Verification plan and evidence

| Control area | Evidence in v0.1 | Next evidence |
|---|---|---|
| Error boundary | `crates/sefir/tests/framework.rs::internal_errors_do_not_leak_details_and_keep_their_status`; `examples/todo/tests/api.rs` Problem Details assertions | Fuzz inputs that trigger every rejection variant; snapshot error bodies |
| Request ID trust | `crates/sefir/tests/framework.rs::client_supplied_request_ids_are_replaced` | Trusted-proxy configuration tests in v0.2 |
| Validation ↔ schema parity | `crates/sefir/tests/framework.rs::openapi_schema_reflects_validation_rules_and_renames`; runtime validation matrix test | Property tests generating DTOs and comparing schema/runtime outcomes; compile-fail `trybuild` tests |
| Body size limits | `crates/sefir/tests/framework.rs::oversized_json_bodies_are_rejected_with_413` | Per-route limit and compressed-body tests in v0.2 |
| Memory safety | `#![forbid(unsafe_code)]` via workspace lints; `cargo geiger` in CI later | Miri only if an approved `unsafe` exception ever exists |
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
