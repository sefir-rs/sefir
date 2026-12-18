# ADR-0029: Release automation, SBOM, ZAP, mutation, and load/soak evidence hooks

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Sefir maintainers

## Context

The roadmap's 1.0 gate needs reproducible release artifacts, an SBOM,
security evidence (ZAP baseline, mutation testing, sustained fuzz/load), and
documentation gates. The repository cannot own external GitHub org/crates.io
credentials or run a multi-hour soak in a PR job, so automation must separate
runnable checks from external release prerequisites.

## Decision

- Add `scripts/release-dry-run.sh` to enumerate/package every publishable crate
  in dependency order and `scripts/generate-sbom.py` (stdlib-only) to emit
  CycloneDX 1.5 JSON from `cargo metadata --locked`.
- Add `.github/workflows/release.yml` (tag/manual) generating/uploading the
  SBOM, attesting it, running package dry-run, and gating actual crates.io
  trusted publishing on external crates.io OIDC configuration. The publish step
  intentionally fails closed with a clear message until crates.io trusted
  publisher settings and crate names exist.
- Add `.github/workflows/zap-baseline.yml` (weekly/manual) that starts
  `examples/secure-api` and runs OWASP ZAP baseline in Docker, uploading HTML/
  JSON/Markdown reports; warnings do not fail the job (`-I`) so findings are
  reviewed and recorded as evidence.
- Add `.github/workflows/mutation.yml` (weekly/manual) with `mutants.toml`
  scoped to `sefir-auth`/`sefir-security`, uploading `mutants.out/`; mutation
  score thresholds remain release evidence to review, not a PR blocker yet.
- Add `scripts/load-soak.sh` + `docs/benchmarks/load-soak-methodology.md` and an
  ignored `examples/secure-api` soak smoke test. CI does not run long soak;
  release evidence records date/commit/machine/duration/results.
- Add compiled mdBook chapters `cookbook.md` and `migration.md` (already tested
  by the guide CI job) and refresh roadmap/security/threat-model/checklist
  statuses.

## Consequences

- Workflows are committed and syntax-reviewable, but their scheduled/live
  evidence (ZAP report, mutation score, sustained soak/fuzz, signed release
  artifacts, trusted publishing) must be produced after external setup
  (crates.io names/OIDC, Docker/collector availability, credentials). The
  repository explicitly labels those as external release gates rather than
  claiming verified results.
- Dependabot remains enabled; dependency-review action, cargo-vet, and a
  reproducible-build/signing verification script remain follow-up hardening.
