# ADR-0001: Core architecture and developer-experience model

- **Status:** Accepted
- **Date:** 2026-12-15
- **Deciders:** Sefir maintainers

## Context

Sefir aims to bring FastAPI-style developer experience to Rust without
rebuilding the HTTP stack or hiding Rust's type system. The first release needs
attribute-based routes, typed extraction, validation, automatic OpenAPI 3.1
documentation, and a clear path to official security and data modules. Every
choice here is hard to reverse once users depend on it.

## Decision

### 1. Transport and middleware foundation

Use **Tokio + Hyper** for async I/O and **Axum + Tower** internally for routing,
extractor machinery, and middleware. FastAPI is a developer-experience layer on
Starlette; Sefir is a developer-experience and security-policy layer on
Axum/Tower. Axum and Tower types are implementation details; the only public
escape hatch is `App::into_router`, which returns an `axum::Router` for
embedding into an existing stack. Upgrading Axum is therefore a single-crate
change covered by contract tests.

### 2. Application state and dependency extraction

The router has one fixed state type, `SefirState`: a reference-counted,
type-indexed map populated by `App::state(value)`. Handlers obtain values with
Sefir's own `State<T>` extractor. Request-scoped data (a future database
transaction, authenticated principal, request ID) travels through extractors
and request extensions, never through `SefirState`.

Why not make `App<S>` generic like Axum? Route macros would then need to prove
`Handler<T, S>` bounds for arbitrary user state types, which makes generated
code and compile errors substantially more complex. A fixed state type keeps
route metadata non-generic and registration explicit. Newtype wrappers cover
multiple values of the same type; applications that need Axum's `FromRef`
substate pattern can finalize with `into_router`.

### 3. Explicit route registration

`#[get]`, `#[post]`, and friends expand the handler plus a hidden module of the
same name containing `__sefir_route() -> RouteEntry`. `routes![handler_a,
handler_b]` collects those entries and passes them to `App::routes`. There is
no `inventory`/`linkme`-style global registry.

Consequences:

- Dead-code stripping and explicit ordering work normally.
- A handler and its hidden module share a name, so `routes![...]` must be in a
  scope where the handler (both value and type/module namespaces) is visible.
- Adding a route always requires touching the builder; there is no
  auto-discovery.
- Route-level status from the attribute is applied by a small response layer
  only when the handler returned `200 OK`; explicit non-200 successes (for
  example `204 No Content`) and all errors keep their status.

### 4. Validation and schemas are owned by Sefir

`Validate` and `Schema` derives parse one `#[validate(...)]` attribute per
field and generate both runtime checks and JSON Schema from it. The generated
code targets Sefir's own minimal `Validate`/`Schema` traits rather than
`schemars`, `validator`, or `utoipa`. This guarantees that documented
constraints and enforced constraints come from the same syntax, keeps the
dependency tree small, and lets security-relevant limits be added in one place.

The cost is a smaller initial rule set and no support yet for generic or
recursive DTOs. New rules require updating both derives and adding contract
tests; that is accepted as the main extension point.

### 5. Crate boundaries

| Crate | Responsibility | May depend on |
|---|---|---|
| `sefir-core` | Extractors, errors, validation traits, schema helpers, route metadata and registration | Axum, Hyper `http`, Serde, UUID, Tracing |
| `sefir-macros` | Route attributes, `Validate` and `Schema` derives | `syn`, `quote`, `proc-macro2` |
| `sefir-openapi` | OpenAPI 3.1 document builder and docs HTML | `sefir-core`, Serde JSON, `http` |
| `sefir` | `App`, server lifecycle, middleware layering, test client, prelude | All of the above, Tokio, Tower, Tower HTTP, Tracing |

Generated macro code always refers to `::sefir::__private::core`, so macro
integration tests live in the facade crate or examples. `sefir-openapi` stays
independent of Axum; the facade mounts its output.

### 6. Errors and fallbacks

All framework-generated errors are `ApiError`, serialized as RFC 9457 Problem
Details with `application/problem+json`. The router installs fallbacks for
unknown paths (404) and unsupported methods (405). `ApiError::internal_from`
logs the source error and returns a generic message.

### 7. Documentation delivery

OpenAPI JSON is served when `.openapi(...)` is configured; the HTML page is
opt-in via `.docs(...)`. v0.1 embeds a small HTML document that loads Scalar
from jsDelivr. Self-hosted assets and CSP guidance are deferred to the
hardening release.

## Alternatives considered

- **Own HTTP server/router on Hyper.** Maximum control, but duplicates a large
  security-sensitive surface that Hyper/Axum/Tower already maintain.
- **Re-export Axum directly.** Less code, but ties the public API and SemVer
  to Axum's extractor traits and makes a future transport change breaking.
- **Generic `App<S>` plus runtime DI container.** More flexible service
  wiring, but weaker compile-time guarantees, service-locator patterns, and
  harder OpenAPI extraction.
- **`inventory`-based route discovery.** Less boilerplate, but hidden global
  state, surprising binary bloat, and non-deterministic ordering.
- **`utoipa`/`schemars` plus `validator`/`garde`.** Mature options, but
  validation constraints would be written twice or would not appear in schemas
  without separate attributes.

## Consequences

- Positive: small public surface, deterministic route registration, one source
  of truth for validation and schemas, isolated Axum dependency.
- Negative: DTO derives are initially limited; route modules share handler
  names; state is keyed only by type; macro-generated code requires the facade
  crate.
- Follow-ups: feature-flag the OpenAPI/docs layers; add compile-fail tests;
  document the `into_router` embedding contract; revisit generic DTO support
  only with a concrete design that keeps schema generation deterministic.
