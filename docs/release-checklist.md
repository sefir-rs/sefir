# Release checklist

This checklist is followed for every published release. It is intentionally
explicit: crates.io publication is effectively irreversible (a version can be
yanked but not replaced), so a mistake costs a version number.

## 0. Before the first public release

- [ ] Register the `sefir-rs` GitHub organization/repository and push `main`.
- [ ] Confirm crate names and ownership on crates.io (`sefir`, `sefir-core`,
      `sefir-macros`, `sefir-openapi`, `sefir-security`, `sefir-auth`,
      `sefir-data`, `sefir-observe`, `sefir-cli`; all were unclaimed at
      planning time).
- [ ] Reserve or publish the project domain used in package metadata and
      Problem Details `type` URIs (`sefir.rs`), or update the URIs first.
- [ ] Enable GitHub private vulnerability reporting, branch protection, secret
      scanning/push protection, and required CI checks.
- [ ] Configure crates.io trusted publishing (OIDC) for the repository and
      GitHub environment, then remove any long-lived token workflow.
- [ ] Install a release signing key (for example Sigstore/cosign) and document
      tag verification for users.

## 1. Version and documentation

- [ ] Decide the version using [ADR-0004](adr/0004-versioning-and-msrv.md).
- [ ] Update workspace version, `CHANGELOG.md`, and migration notes.
- [ ] Update `ROADMAP.md` checkboxes and the threat model's status table.
- [ ] Check README quick start against the actual API.
- [ ] Confirm every security claim in README/SECURITY has a test or evidence;
      remove or qualify anything not yet true. Check auth/MCP/limiter/fuzz
      claims against current code and tests rather than older notes.
- [ ] Review `SECURITY.md`, `docs/security/threat-model.md`, and README status
      text for drift from implemented behavior and CI evidence.

## 2. Local gates

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
cargo +1.89.0 test --workspace --all-features --locked
cargo check -p sefir --no-default-features --lib --tests --locked
cargo test -p sefir --no-default-features --test minimal --locked
cargo check -p sefir --features client --all-targets --locked
cargo test -p sefir-security --features client --lib --locked
cargo check -p sefir --features redis --locked
cargo test -p sefir-security --features redis --lib --locked
cargo test -p sefir-observe --locked
cargo test -p sefir --features observe --test observe --locked
DATABASE_URL=postgres://sefir:sefir@127.0.0.1:5432/sefir cargo test -p sefir-data --locked
cargo test -p sefir-data --test postgres --locked  # skips cleanly without DATABASE_URL
cargo test -p sefir --features data --test data --locked
cargo test -p sefir-cli --locked
cargo test -p sefir --test upload --locked
cargo test -p sefir --features otel --test observe --locked
cargo test -p sefir-observe --features otel --lib --locked
cargo check -p sefir-example-production --locked
scripts/release-dry-run.sh
python3 scripts/generate-sbom.py > /tmp/sefir-sbom.json
cargo machete --with-metadata --skip crates/sefir-cli/templates
cargo build -p sefir --all-features --locked
mdbook build docs/book -d target/mdbook
mdbook test docs/book -L target/debug/deps
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps --locked
cargo audit
cargo deny check
```

- [ ] All gates pass locally on the release commit.
- [ ] CI is green on Linux, macOS, and Windows, including MSRV 1.89.
- [ ] License files inside each crate directory still match the workspace root
      (`LICENSE-MIT`, `LICENSE-APACHE`).
- [ ] No real secrets or `.env` files are tracked.
- [ ] `cargo package -p <crate> --list` includes `src/`, `LICENSE-MIT`, and
      `LICENSE-APACHE` (and the README for the facade crate).

## 3. Publish dry run and order

`cargo publish --dry-run` for crates that depend on other unpublished Sefir
crates can only succeed after lower crates are published (or in a temporary
registry). Publish in dependency order:

1. `sefir-core`
2. `sefir-macros`
3. `sefir-security`
4. `sefir-auth`
5. `sefir-openapi`
6. `sefir-data`
7. `sefir-observe`
8. `sefir`
9. `sefir-cli`

For each crate before publishing:

```bash
cargo publish -p sefir-core --dry-run --locked
cargo publish -p sefir-core --locked
# wait until the new version is visible in the crates.io index
cargo publish -p sefir-macros --dry-run --locked
cargo publish -p sefir-macros --locked
cargo publish -p sefir-security --dry-run --locked
cargo publish -p sefir-security --locked
cargo publish -p sefir-auth --dry-run --locked
cargo publish -p sefir-auth --locked
cargo publish -p sefir-openapi --dry-run --locked
cargo publish -p sefir-openapi --locked
cargo publish -p sefir-data --dry-run --locked
cargo publish -p sefir-data --locked
cargo publish -p sefir-observe --dry-run --locked
cargo publish -p sefir-observe --locked
cargo publish -p sefir --dry-run --locked
cargo publish -p sefir --locked
cargo publish -p sefir-cli --dry-run --locked
cargo publish -p sefir-cli --locked
```

Checklist for each publish:

- [ ] `--dry-run` completes verification (packaging + compile of packaged
      crate).
- [ ] The packaged file list contains no unintended files and includes license
      texts and README where relevant.
- [ ] Publish uses OIDC trusted publishing; no long-lived token is exported.
- [ ] Wait for index propagation before dry-running the next dependent crate.

Current v0.1 status (local, before the first publish): `sefir-core` and
`sefir-macros` pass `cargo publish --dry-run` including license files in the
package. `sefir-openapi` and `sefir` dry runs are blocked until their internal
dependencies exist on crates.io, which is expected for the first release.

## 4. Tag, artifacts, and announcement

- [ ] Create signed tag `vX.Y.Z` on the exact release commit.
- [ ] Publish GitHub release notes generated from the changelog.
- [ ] Attach or link SBOM (CycloneDX) and provenance once the release workflow
      is automated.
- [ ] Verify installation from crates.io in a clean container:

  ```bash
  cargo new --bin sefir-smoke && cd sefir-smoke
  cargo add sefir@X.Y.Z serde --features serde/derive
  cargo add tokio --features macros,rt-multi-thread
  # build the README example and run it
  ```

- [ ] Announce the release with links to the changelog, migration notes, and
      security status. For pre-1.0 releases, repeat that the API is unstable.
- [ ] Open a tracking issue for any deferred items found during release.
