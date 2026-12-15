# ADR-0009: TOTP/recovery-code helpers and per-account login throttling

- **Status:** Accepted
- **Date:** 2026-12-16
- **Deciders:** Sefir maintainers

## Context

Password-only login remains exposed to credential stuffing and phishing. Sefir
already has IP-based rate limiting, Argon2id password hashing, and constant-
timing dummy verification, but needs second-factor primitives and a per-account
lockout that works even when an attacker rotates source IP addresses. The
framework must not invent TOTP/HMAC cryptography, and it must not encourage
storing raw account identifiers or secrets in memory.

## Decision

### TOTP and recovery codes (`sefir-auth::mfa`, always compiled)

- TOTP generation/verification uses the `totp-rs` crate (HMAC-SHA1/256/512);
  Sefir wraps it with configuration validation, replay-step tracking, and
  redacted enrollment output.
- `TotpConfig` defaults: 6 digits, 30-second step, skew 1, SHA-1. Validation
  rejects digits outside 6–8, zero step, or skew above 2. SHA-256/SHA-512 are
  available, with documentation that authenticator support varies.
- `enroll_totp(config, issuer, account)` generates a random 160-bit secret,
  an `otpauth://` URL, and 10 recovery codes. Issuer/account must be non-empty
  and contain no `:`. `TotpEnrollment` and `RecoveryCodes` redact secrets,
  URLs, plaintext codes, and hashes in `Debug`.
- `verify_totp(secret_base32, code, config, now, last_used_step)` returns the
  matched step counter only if it is newer than `last_used_step` (RFC 6238
  one-time-use rule); the caller persists the new step atomically. Previous
  and next steps are accepted only within skew; a zero skew rejects adjacent
  steps. The helper never panics on invalid code/secret input.
- Recovery codes contain 12 random bytes (96 bits) as 24 uppercase hex digits
  grouped by dashes. Applications store SHA-256 hashes of the normalized code;
  `find_recovery_code` normalizes input, compares every stored hash in constant
  time, and returns the matched index so the caller can atomically remove it.
- Applications own storage of the TOTP secret (encrypted at rest), the last
  used step, and recovery-code hashes. MFA is not yet wired into a built-in
  login endpoint; the helpers are composed by application handlers.

### Per-account login limiter (`LoginLimiter`)

- `LoginLimiterConfig { max_failures, failure_window, lockout }`, defaults
  5 failures / 15 minutes → 15 minute lockout. Durations and `max_failures`
  must be positive.
- Account identifiers are normalized (trim, lowercase) and hashed with
  SHA-256 under a fixed domain prefix before storage; raw usernames/emails are
  never kept as map keys.
- Flow: `check(account)` before verification; on failure `record_failure`;
  on success `record_success`. The same flow must run for known and unknown
  accounts so lockout does not reveal account existence. The example records
  failures for every invalid attempt.
- Capacity is bounded at 100,000 accounts. Expired entries are pruned; when
  the table is full after pruning, unknown accounts are denied (fail closed)
  instead of evicting entries, so an attacker cannot displace another account's
  lockout. The lock uses poison recovery so a panic does not disable throttling.
- State is in-memory and process-local. Multi-instance deployments need a
  shared limiter or database-backed counters.

## Consequences

- Unit tests verify RFC 6238 SHA-1/SHA-256/SHA-512 vectors, enrollment shape
  and redaction, replay/step/skew handling, recovery-code normalization and
  single-use indexing, invalid configuration, lockout expiry, per-account
  isolation, and success clearing.
- `examples/secure-api` applies the limiter to `/auth/login` (5 failures locks
  that account; unknown names behave the same), returns `429 login_throttled`,
  and audits `login_failed` with reason `login_throttled`. Tests cover lockout
  and isolation between accounts.
- Deliberate trade-off: an attacker can lock a known account for the lockout
  window by failing logins (account-lockout denial of service). Operators can
  tune the window/lockout, combine it with IP rate limiting, notify users, or
  switch to proof-of-work/risk-based challenges later.
- MFA helpers are not a complete login ceremony: the application must provide
  enrollment (authenticated), verify the second factor after password success,
  bind recovery to authenticated sessions, and protect secrets at rest.
  Recovery-code consumption must be atomic in the application's store to avoid
  concurrent double use.
