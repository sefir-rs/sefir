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
| `0.1.x` (experimental) | Current development line; best effort |
| `< 0.1` | No |

A formal support-window policy will be published with 1.0.

## Security model and current guarantees

The project is built in layers; see [the threat model](docs/security/threat-model.md)
for controls, status, and known gaps.

Currently implemented in v0.1:

- **Memory safety:** all workspace crates forbid `unsafe` code
  (`#![forbid(unsafe_code)]`). HTTP parsing and async I/O come from Tokio,
  Hyper, Tower, and Axum rather than bespoke implementations.
- **Panic-free error boundary:** `ApiError::internal_from` logs the real error
  and returns a generic message. Client-facing Problem Details never include
  internal error text, SQL, or paths from those errors.
- **Input rejection:** JSON, query, and path extraction failures return
  `application/problem+json`; content-type and size failures map to `415` and
  `413`. Axum's default request body limit applies to JSON extraction.
- **Derived validation:** `Validated<Json<T>>` and `Validated<Query<T>>` run
  validation before the handler. Validation limits the length of strings and
  collections and the numeric range of values, and produces stable error codes.
- **Correlation IDs:** client-supplied `x-request-id` headers are stripped and
  replaced with a fresh UUID, so callers cannot spoof correlation IDs or inject
  content into request logs through that header.
- **Opt-in documentation surface:** `/docs` exists only when `.docs(...)` is
  called. Unknown routes and methods return Problem Details.
- **Dependency hygiene:** CI runs `cargo audit`, `cargo deny`, and secret
  scanning; dependencies are locked for CI.
- **No hidden crypto:** v0.1 does not implement authentication or cryptography.
  When those modules arrive they will use established crates (for example
  Argon2id via the `argon2` crate and TLS via `rustls`), never custom
  cryptographic primitives.

## Known limitations (v0.1)

These are not hypothetical; do not treat a v0.1 application as internet-facing
hardened software:

- No authentication or authorization enforcement. The `security = "bearer"`
  route option only adds declarative metadata to OpenAPI.
- No built-in CORS, CSRF, security headers, host validation, trusted-proxy
  handling, rate limiting, handler timeouts, or per-route body limits.
- No built-in HTTPS/TLS termination or HSTS. Terminate TLS at a properly
  configured reverse proxy and set security headers there until v0.2.
- No panic-catching layer; a panicking handler can drop its connection without
  a normalized Problem Details response.
- The interactive docs page loads the Scalar bundle from jsDelivr. It is
  opt-in, and exposing it can leak your API surface. Self-hosted docs and CSP
  guidance are planned.
- Email validation is a structural ASCII check, not deliverability or full
  RFC 5322 validation.
- `Validate` and `Schema` derives do not yet support generic or recursive DTOs.
- `X-Forwarded-For` and similar headers are not interpreted; never rely on
  client IPs for access decisions in v0.1.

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
