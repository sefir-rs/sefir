# Contributing to Sefir

Thanks for helping build a safer Rust API framework. Please read this guide
and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) before contributing.

> Security vulnerabilities must not be reported in public issues or pull
> requests. Follow [SECURITY.md](SECURITY.md) instead.

## Development setup

- Rust stable (the workspace tracks an MSRV of 1.89, edition 2024).
- No database, Docker, or external service is required for the default test suite.
  PostgreSQL and Redis integration tests are `#[ignore]`d or skip cleanly unless
  `DATABASE_URL` / `REDIS_URL` are set; CI runs them against service containers.
- Platform support is Linux, macOS, and Windows; CI runs all three.

```bash
git clone https://github.com/sefir-rs/sefir.git
cd sefir

cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
cargo test -p sefir-security --features client --lib
cargo check -p sefir --no-default-features --lib --tests
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo audit
cargo deny check
```

Clippy denies `clippy::unwrap_used` and `clippy::expect_used` outside tests. If an
`expect` documents a true invariant, add a narrow `#[allow(clippy::expect_used, reason = "...")]`.
Nested `Cargo.toml` files are excluded from crates.io packages, so template
manifests are stored as `Cargo.toml.tpl`.

## Project layout

| Path | Purpose |
|---|---|
| `crates/sefir` | Facade crate: `App`, test client, prelude, re-exports |
| `crates/sefir-auth` | Passwords, JWT/JWKS, sessions + CSRF, API keys, auth extractors, RBAC |
| `crates/sefir-core` | Extractors, errors, validation, schemas, route metadata |
| `crates/sefir-data` | SeaORM database, migrations, transactions, pagination, idempotency, ETag |
| `crates/sefir-observe` | Prometheus metrics, health endpoints, optional OTLP export |
| `crates/sefir-commerce` | Money, tax, catalog, stock, carts, orders, payments, and shop routes |
| `crates/sefir-fieldservice` | Work orders, quotes, dispatch, privacy-aware location, invoices, reviews, warranty |
| `crates/sefir-cli` | The `sefir` command-line tool and project templates |
| `crates/sefir-macros` | Route attribute macros, `Validate` and `Schema` derives |
| `crates/sefir-openapi` | OpenAPI 3.1 document builder and docs page |
| `crates/sefir-security` | Security headers, CORS, host allowlist, limits, timeouts, concurrency cap, in-memory rate limiting |
| `examples/` | Runnable examples that double as integration tests |
| `docs/adr/` | Architecture and policy decisions |
| `docs/security/` | Threat model and security notes |

Macro-generated code resolves runtime items through
`::sefir::__private::core`, so integration tests for macros live in the
`sefir` facade crate or in examples, not in `sefir-core`.

## Design rules

1. **Secure by default.** New features must ship with the safe behavior as the
   default and an explicit way to opt out. Document the trade-off.
2. **Single source of truth.** A validation constraint must be represented in
   both runtime behavior and the generated schema from the same attribute.
   Add contract tests when adding an extractor or schema feature.
3. **No global mutable state.** Routes are registered explicitly; request
   context travels through extractors. Do not introduce lazy global registries.
4. **No `unsafe`.** Workspace crates forbid `unsafe` code. If a feature seems
   to require it, open an issue or ADR first.
5. **No bespoke cryptography or parsing.** Use established crates and keep the
   security boundary in policies, defaults, and integration code.
6. **Client-safe errors.** New error paths return Problem Details with stable
   codes. Internal details go to logs, never to response bodies. Add a test
   that asserts the leak does not happen.
7. **Feature flags over mandatory weight.** Optional modules arrive as separate
   crates or features so applications pay only for what they use.

## Making a change

- Open an issue for substantial features, new public API, new dependencies, or
  changes to security behavior so design can be agreed before implementation.
- Keep pull requests focused. Include tests for behavior and, where relevant,
  tests for rejected input and information leaks.
- Add or update rustdoc, the README, `CHANGELOG.md`, and any affected OpenAPI
  contract tests.
- Record architectural decisions in `docs/adr/` using the existing template
  style. Update `docs/security/threat-model.md` when a change affects trust
  boundaries, input handling, authentication, or dependencies.
- Run the checks above. CI also runs `cargo deny`; locally you can install it
  with `cargo install cargo-deny --locked`.

### Commit and pull request conventions

- Use clear, imperative commit subjects ("Add CORS layer", not "added stuff").
- Explain *why* in the commit body when the change is not obvious.
- Sign off commits (`git commit -s`) to certify the Developer Certificate of
  Origin. Contributions are accepted under MIT OR Apache-2.0, matching the
  project license.
- Link related issues and describe how you tested the change, including the
  commands you ran.

## Review priorities

Reviewers look for, in order: correctness of security behavior, absence of
information leaks, API ergonomics and consistency, test coverage including
negative cases, documentation accuracy, and performance impact. A finding
that a documented security control does not hold is a release blocker.

## Releases

Only maintainers publish releases. The versioning and MSRV policy lives in
[ADR-0004](docs/adr/0004-versioning-and-msrv.md) and [GOVERNANCE.md](GOVERNANCE.md).
