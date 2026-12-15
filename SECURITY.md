# Security Policy

Sefir aims to make the secure choice the default choice. No framework can
guarantee that an application is secure, and Sefir has not yet received an
independent security audit. This document explains how to report problems,
what is currently supported, and what the project does and does not promise.

## Reporting a vulnerability

**Do not open a public issue, discussion, or pull request for a suspected
vulnerability.**

Report it privately through a [GitHub Security Advisory][advisory] on the
`sefir-rs/sefir` repository. If private reporting is unavailable on the
published repository, contact the repository owner privately through GitHub
and ask for a secure channel before sharing details.

Please include:

- affected crate and version (or commit),
- a minimal reproduction or proof of concept,
- the impact you believe it has and the attack preconditions,
- any suggested fix or mitigation, if you have one.

Never include real credentials, production data, or third-party personal data
in a report.

### What to expect

| Step | Target |
|---|---|
| Initial acknowledgement | within 3 business days |
| Triage and severity assessment | within 10 business days |
| Fix or documented mitigation for confirmed critical/high issues | as soon as practical, prioritized over feature work |
| Coordinated disclosure | 90 days after the report by default, shortened or extended by mutual agreement |

Please give the maintainers a reasonable opportunity to release a fix before
publishing details. We will credit reporters in the advisory unless you prefer
to remain anonymous. There is currently no paid bug bounty.

## Supported versions

Sefir is pre-1.0. Only the latest published minor line receives security fixes
(for example, `0.3.x` while `0.3` is current). Older minor lines are not
maintained. Security fixes may include breaking changes where necessary to
protect users; such changes are called out in the advisory and changelog.

| Version | Supported |
|---|---|
| `0.2.x` (development, not yet published) | Current development line; best effort |
| `0.1.x` (experimental) | Local bootstrap only; no public release yet |
| `< 0.1` | No |

A formal support-window policy will be published with 1.0.

## Security model and current guarantees

The project is built in layers; see [the threat model](docs/security/threat-model.md)
for controls, status, and known gaps.

Currently implemented across the v0.1 core and the v0.2 security baseline
(local working tree, unreleased):

- **Memory safety:** all workspace crates forbid `unsafe` code
  (`#![forbid(unsafe_code)]`). HTTP parsing and async I/O come from Tokio,
  Hyper, Tower, and Axum rather than bespoke implementations.
- **Panic and error boundary:** `ApiError::internal_from` logs the real error
  and returns a generic message. Handler panics are caught and converted to a
  sanitized `500` Problem Details response. Internal error text, SQL, and paths
  never reach clients.
- **Security headers by default:** `sefir-security` adds CSP
  `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, a restrictive
  `Permissions-Policy`, and COOP/CORP `same-origin` to every response that
  passes through the middleware, including errors and caught panics. HSTS is
  available and emitted only for requests considered HTTPS
  (`assume_https(true)` behind a trusted TLS proxy).
- **Request limits:** request URI (8 KiB), header count (100), header value
  size (8 KiB), body size (2 MiB via Axum's body-limit layer, matching the
  `Json` extractor), and a 30-second handler timeout are enabled by default.
  Optional concurrency and per-peer in-memory rate limits return Problem
  Details with `Retry-After` and `X-RateLimit-*` headers.
- **Host allowlist and CORS:** host allowlists are opt-in and exact-match.
  CORS is deny-by-default with explicit origin/method/header allowlists;
  wildcard origin with credentials and wildcard request headers are rejected at
  configuration time, and preflight failures return `403` Problem Details.
- **Input validation and errors:** JSON, query, and path extraction failures
  return `application/problem+json`; content-type and size failures map to
  `415` and `413`. Derived validation limits string/collection lengths and
  numeric ranges with stable error codes.
- **Correlation IDs:** client-supplied `x-request-id` headers are stripped and
  replaced with a fresh UUID, so callers cannot spoof correlation IDs or inject
  content into request logs through that header.
- **Opt-in documentation surface:** `/docs` exists only when `.docs(...)` is
  called. Unknown routes and methods return Problem Details.
- **Dependency hygiene:** CI runs `cargo audit`, `cargo deny`, and secret
  scanning; dependencies are locked for CI.
- **No hidden crypto:** the project does not implement authentication or
  cryptography yet. When those modules arrive they will use established crates
  (for example Argon2id via the `argon2` crate and TLS via `rustls`), never
  custom cryptographic primitives.

## Known limitations (pre-1.0)

These are not hypothetical; do not treat a current Sefir application as
internet-facing hardened software:

- No authentication or authorization enforcement. The `security = "bearer"`
  route option only adds declarative metadata to OpenAPI.
- No CSRF protection yet. No cookie-authenticated sessions exist in the
  framework either; CSRF defenses will land with the auth/session work.
- No trusted-proxy support. `X-Forwarded-For`, `Forwarded`, and
  `X-Forwarded-Proto` are ignored for peer identity and HTTPS detection, which
  prevents spoofing but means rate limits see the proxy's address and HSTS
  needs `assume_https(true)` behind a TLS proxy.
- No per-route body limits, shared/Redis rate-limit storage, or production
  profile that refuses weak configuration. There is no request decompression,
  so compressed-body attacks are not yet a reachable path.
- No `SafeHttpClient`/SSRF helper yet; outbound requests are the application's
  responsibility.
- No built-in TLS termination. Terminate TLS at a properly configured reverse
  proxy and use `assume_https(true)` for HSTS.
- The interactive docs page loads the Scalar bundle from jsDelivr. It is
  opt-in, and exposing it can leak your API surface. Self-hosted docs guidance
  is planned.
- Email validation is a structural ASCII check, not deliverability or full
  RFC 5322 validation.
- `Validate` and `Schema` derives do not yet support generic or recursive DTOs
  or `#[serde(flatten)]`.
- Fuzz harnesses are committed but have not yet been run in CI; ZAP baseline
  automation and an independent audit are still pending.

## Supply chain and release security

- Dependency versions are pinned by `Cargo.lock` for applications and CI;
  `cargo deny` enforces the license and source policy, and `cargo audit` checks
  the RustSec advisory database.
- GitHub Actions are pinned to full commit SHAs and run with least privilege.
- Before 1.0, releases will use crates.io trusted publishing (OIDC), signed
  tags, and published SBOMs; v0.1 release tooling is still being finalized.
- New dependencies require justification in review, including maintenance
  status, license, and whether the standard library or an existing dependency
  can do the job.

## Scope

In scope: code in `crates/`, macro-generated code, examples that are presented
as deployment templates, and the documented security claims.

Out of scope for this policy: vulnerabilities in third-party dependencies with
no exploitable path through Sefir (report those upstream), applications built
with Sefir, and the construction of deliberately vulnerable test fixtures.

[advisory]: https://github.com/sefir-rs/sefir/security/advisories/new
