# ADR-0004: Versioning, release cadence, and MSRV policy

- **Status:** Accepted
- **Date:** 2026-12-15
- **Deciders:** Sefir maintainers

## Context

Sefir is pre-1.0 and will iterate quickly on API ergonomics while security
modules are built. Users still need predictable rules for upgrades, compiler
requirements, and which versions receive fixes. The policy must be honest about
what `0.x` means and must not promise stability before the API has been tested
in real applications.

## Decision

### Versioning

- Sefir follows **Semantic Versioning 2.0.0**.
- During `0.x`, minor versions may contain breaking changes. Such changes are
  listed at the top of the changelog with migration notes. Patch releases do
  not intentionally break the public API.
- `1.0.0` is published only when the API freeze, documentation, and security
  gates in `ROADMAP.md` are met. After `1.0`, breaking changes require a major
  version.
- Before `1.0`, only the latest minor line receives security fixes. After
  `1.0`, the latest two minor lines will receive security fixes during a
  published support window.
- Features are deprecated before removal after `1.0`: at least one minor
  release with a deprecation notice and migration guidance, and not fewer than
  six months for widely used APIs.

### MSRV (minimum supported Rust version)

- The v0.1 MSRV is **Rust 1.89**, the lowest toolchain supported by the
  resolved dependency set (Edition 2024 itself needs 1.85; `uuid` 1.29 sets the
  current floor at 1.89). The value is verified in CI, not assumed.
- CI tests both the current stable toolchain and the declared MSRV on Linux,
  macOS, and Windows for stable; MSRV runs on Linux.
- The MSRV may be raised in a **minor** release (or `0.x` minor) when needed
  for security or dependency updates. It is never raised in a patch release.
  A raise is documented in the changelog with the reason and the new minimum.
- Dependencies are selected so the declared MSRV keeps compiling. If an
  upstream dependency raises its MSRV above ours, we either pin a compatible
  version, update our MSRV in a minor release, or replace the dependency.

### Release process

1. All CI gates pass on the release commit: formatting, Clippy with warnings
   denied, workspace tests, rustdoc with warnings denied, `cargo-audit`, and
   `cargo-deny`. From 1.0, `cargo-semver-checks` also runs against the previous
   release.
2. Update versions, `CHANGELOG.md`, and any migration notes in a release pull
   request.
3. Run `cargo publish --dry-run` for each crate in dependency order.
4. Tag the release (`vX.Y.Z`) and publish crates in dependency order:
   `sefir-core`, `sefir-data`, `sefir-security`, `sefir-auth`, `sefir-macros`,
   `sefir-observe`, `sefir-openapi`, `sefir`, then `sefir-cli`.
5. Verify the published artifacts from a clean environment using the packaged
   crates, not the workspace paths.
6. Create GitHub release notes. Starting with the trusted-publishing migration,
   releases are published via crates.io OIDC, with signed tags and SBOMs.

Release cadence is phase-driven while pre-1.0 (release when a phase gate is
met) and semester-paced for minors after 1.0. Security patches are released as
soon as they are ready, independently of the feature cadence.

## Consequences

- Users pinning `sefir = "0.1"` should read changelogs before minor upgrades.
- CI cost increases slightly because the MSRV and stable toolchains are both
  tested; this is accepted to keep the stated MSRV trustworthy.
- Release engineering remains manual and small while pre-1.0, with automation
  added before 1.0.
