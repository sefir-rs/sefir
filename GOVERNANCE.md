# Governance

Sefir is an open-source project maintained by its contributors. This document
describes how decisions are made today and how that process is expected to
evolve. It is intentionally lightweight while the project is pre-1.0.

## Roles

- **Maintainers** have merge, release, and security-response responsibility.
  They are listed in the repository's maintainer team and `CODEOWNERS` once the
  public organization is set up. At v0.1, the founding maintainer holds this
  role.
- **Contributors** are anyone who files an issue, reviews a change, improves
  documentation, or submits a pull request.
- **Security reporters** follow [SECURITY.md](SECURITY.md) and receive credit
  in advisories unless they prefer otherwise.

Additional maintainers are invited after sustained, high-quality
contributions and demonstrated care with security-sensitive code. Maintainers
who become inactive for an extended period may move to emeritus status.

## Decision making

- **Routine changes** (bug fixes, docs, tests, small API improvements) are
  decided by pull-request review. One maintainer approval is required to merge;
  the author cannot approve their own change.
- **Substantial changes** (new public API, architecture changes, new
  dependencies, security-behavior changes) start as an issue with a short
  design sketch. If there is no sustained objection after review, the change
  may proceed (lazy consensus).
- **Architecture and security decisions** are recorded as ADRs in
  `docs/adr/`. Security requirements take priority over convenience, release
  speed, and backwards compatibility within the pre-1.0 policy.
- **Disagreements** are resolved by discussion focused on user impact and
  evidence. If consensus fails, maintainers decide by simple majority; a
  security concern held by any maintainer blocks a release until documented
  and explicitly accepted.

## RFC and ADR process

An ADR is required for decisions that are expensive to reverse: layering and
dependencies, public API contracts, error semantics, versioning, supported
platforms, cryptographic choices, and supply-chain policy. Copy the structure
of an existing ADR, set its status to `Proposed`, and open a pull request. It
becomes `Accepted` when a maintainer merges it; rejected proposals are kept
with status `Rejected` so the reasoning is not lost.

## Releases

- Only maintainers publish to crates.io and create release tags.
- Every release passes the CI gates in `.github/workflows/ci.yml` and the
  release checklist: changelog entry, version bump, MSRV check, `cargo
  semver-checks` from v1.0, and a publish dry run.
- Security releases are prepared privately through GitHub Security Advisories
  and coordinated with reporters.
- Versioning and MSRV rules are in [ADR-0004](docs/adr/0004-versioning-and-msrv.md).

## Security response

The maintainer on security duty triages private reports within the targets in
[SECURITY.md](SECURITY.md). Confirmed vulnerabilities block release until fixed
or explicitly mitigated and documented. A post-incident note is published for
confirmed vulnerabilities unless disclosure would put users at greater risk.

## Changes to this document

Governance changes follow the same pull-request review as code. Before 1.0,
this document may change as the maintainer group grows; material changes are
announced in the changelog.
