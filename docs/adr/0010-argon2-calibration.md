# ADR-0010: Argon2id parameter calibration

- **Status:** Accepted
- **Date:** 2026-12-16
- **Deciders:** Sefir maintainers

## Context

`PasswordHasher` enforces OWASP-minimum Argon2id parameters (19 MiB memory,
2 iterations, >= 1 lane, >= 32-byte output) and defaults to those minimums.
Deployments are told to tune parameters so a single hash takes roughly
250–500 ms, but manual tuning is error-prone and hardware dependent. A
calibration helper must not silently weaken the OWASP minimums, must not loop
unboundedly, and must be honest that a timing measurement is an estimate.

## Decision

- `Argon2Calibration` configures the search:
  - `target: Duration` — desired minimum duration for one hash (default
    250 ms);
  - `memory_kib: u32` — fixed memory cost (default 64 MiB, must be >= 19 MiB);
  - `max_iterations: u32` — upper bound for the iteration search (default 10,
    must be 2–100);
  - `parallelism: u32` — lanes (default 1, must be >= 1).
- `PasswordHasher::calibrated(settings)` validates the settings, then for
  `t_cost` from 2 through `max_iterations` creates Argon2id v0x13 parameters
  with the fixed memory and measures one real hash. It stops at the first
  iteration count whose measured time is at least `target`.
- If the minimum parameters already exceed the target, the minimum is kept;
  parameters below OWASP minimums are never returned.
- If even `max_iterations` stays below the target, the hasher with
  `max_iterations` is returned (bounded work, no error). The result always
  includes a valid dummy hash for unknown-user verification.
- `PasswordHasher::calibrated_default()` uses `Argon2Calibration::default`.
- Calibration is a startup operation, not a per-request operation; each
  candidate performs a real hash (at `max_iterations`, up to that many
  hashes plus dummy-hash setup).

## Consequences

- Unit tests cover invalid settings (zero target, memory below minimum,
  iterations out of range, zero parallelism), the minimum-clamp case with a
  1 ms target, and the unreachable-target case with `max_iterations = 2`,
  plus hash/verify round-trip.
- The target duration is a CPU-time goal on the calibration machine. It does
  not capture memory pressure, concurrent load, or differences between the
  calibration host and production CPUs; deployments must calibrate in the
  production CPU class and re-check after hardware changes.
- Stored PHC hashes embed their parameters, so raising the calibrated cost
  does not break existing passwords; `PasswordHasher::needs_rehash` (checked
  after successful login) supports gradual upgrades.
