# ADR-0003: License

- **Status:** Accepted
- **Date:** 2026-12-15
- **Deciders:** Sefir maintainers

## Context

Sefir is intended to be published as an open-source Rust framework and used by
individuals and companies. The Rust ecosystem has a strong norm for permissive
dual licensing, and the chosen license must be compatible with the
dependencies Sefir relies on and easy for contributors to accept.

## Decision

- Sefir is dual-licensed under **MIT OR Apache-2.0**, at the user's option.
- The repository includes `LICENSE-MIT` and `LICENSE-APACHE`, and every
  published crate declares `license = "MIT OR Apache-2.0"`.
- Contributions are accepted under the same dual license. Contributors sign
  off commits under the Developer Certificate of Origin; no separate copyright
  assignment or contributor license agreement is required.
- Dependencies must use licenses on the allowlist in `deny.toml`. Adding a new
  license family requires a pull-request discussion and an update to that
  policy.
- The license covers source code and documentation. It does not grant rights
  to use the Sefir name or visual identity in a way that suggests endorsement;
  a trademark policy may be added before a public launch.

## Alternatives considered

- **MIT only.** Simpler, but lacks the explicit patent grant some companies
  require.
- **Apache-2.0 only.** Provides a patent grant but is less convenient for
  projects that prefer the shortest permissive license.
- **MPL-2.0 or copyleft.** Stronger reciprocity, but reduces adoption in the
  commercial API and SaaS audience Sefir targets.

## Consequences

- Users may choose either license, and the Apache-2.0 option includes an
  express patent grant.
- The dual-license files and SPDX identifier must be kept consistent in every
  crate manifest and release artifact.
