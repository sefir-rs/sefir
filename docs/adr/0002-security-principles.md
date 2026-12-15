# ADR-0002: Security principles and release gates

- **Status:** Accepted
- **Date:** 2026-12-15
- **Deciders:** Sefir maintainers

## Context

Sefir's stated goal is to be secure by default. That claim is only meaningful
if it is translated into concrete behavior, tests, and release gates. This ADR
records the non-negotiable engineering rules that apply to every crate and
module. It does not claim that the framework makes an application secure;
authorization and business rules remain application responsibilities.

## Decision

1. **Safe defaults, explicit opt-out.** Features that can expose data or
   resources (docs, CORS, wildcard hosts, debug output, permissive uploads)
   are off or restrictive unless configured. Any relaxation must be visible in
   code review and documented with its risk.
2. **Fail closed in production.** The production profile (introduced in v0.2)
   refuses to start when security-critical configuration is missing or weak,
   such as absent secrets, wildcard CORS with credentials, invalid proxy
   trust, or enabled debug docs. Development convenience must not silently
   carry into production.
3. **No custom cryptography, TLS, or HTTP parsing.** Authentication and
   transport modules use established crates. Primitives are never invented in
   this repository. Cryptographic parameters and algorithm allowlists are
   reviewed and documented.
4. **No `unsafe`.** All workspace crates forbid `unsafe` code. Exceptions would
   require an ADR, a documented safety argument, dedicated tests, and Miri
   coverage.
5. **Client-safe error boundary.** Every rejection and internal failure returns
   Problem Details with a stable code. Internal error text, SQL, file paths,
   secrets, and stack traces never appear in responses. Unexpected failures are
   logged with correlation IDs. Each new error path gets a test proving the
   absence of leaked detail.
6. **Do not trust correlation identifiers from clients.** Client-supplied
   `x-request-id` values are removed and replaced with server-generated UUIDs
   so they cannot spoof trace correlation or inject log content. Trusted
   upstream IDs will require explicit configuration in the proxy-hardening
   release.
7. **Validate at the boundary; authorize explicitly.** Inputs are checked for
   type, size, format, and semantics. Validation is not authorization: object-
   and function-level checks will be explicit extractors/policies, default to
   deny, and be covered by negative tests in examples and templates.
8. **Least privilege and minimal surface.** Dependencies are added only with
   justification, kept current, and audited in CI. Documentation UI and other
   convenience surfaces are opt-in. Macro code is generated only from explicit
   registration, with no global mutable registries.
9. **Evidence over claims.** A security control is not complete until it has an
   automated test or CI check. Release gates include `cargo-deny`,
   `cargo-audit`, Clippy with warnings denied, formatting, docs build with
   warnings denied, and the test suite across stable and MSRV on supported
   platforms. Later releases add fuzzing, DAST, mutation testing, and an
   independent review before 1.0 where resourced.
10. **Honest disclosure.** `SECURITY.md` documents reporting channels, response
    targets, supported versions, and known limitations. If an independent audit
    is not performed before 1.0, the release is explicitly labelled
    unaudited.

## Current status (v0.1)

Implemented now: no `unsafe`; client-safe `internal_from`; Problem Details for
extractor failures and 404/405; derived length/range/email validation;
correlation-ID replacement; opt-in docs; no authentication or custom crypto to
get wrong; CI security checks.

Planned and tracked in the threat model: CORS, CSRF, security headers, limits,
timeouts, rate limiting, trusted proxy handling, SSRF-safe outbound client,
authentication, authorization, audit hooks, fuzzing, and production profile.

## Consequences

- Security work precedes feature breadth when they conflict; v0.1 is
  intentionally labelled experimental until the v0.2/v0.3 gates are met.
- Adding a dependency or an input-processing path has review and testing
  obligations beyond compiling code.
- Marketing or documentation must not describe planned controls as present.
