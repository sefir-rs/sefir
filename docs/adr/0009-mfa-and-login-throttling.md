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
- `generate_totp(secret_base32, config, now)` produces the current code for
  enrollment checks, tooling, and tests.
- `MfaChallengeManager` issues single-use challenge tokens after password
  verification and before the second factor. A random 32-byte token is
  returned once; only its SHA-256 hash is stored. Default TTL is 5 minutes,
  pending challenges are bounded at 100,000 with fail-closed issuance, and
  `consume` removes the challenge atomically before factor verification so a
  failed code cannot reuse the same challenge and parallel brute force requires
  restarting login.
- `TotpSecretCipher` (ADR-0012) provides XChaCha20-Poly1305 authenticated
  encryption for TOTP secrets at rest with subject-bound AAD; applications own
  the key lifecycle (secret manager/KMS, rotation) as well as the last used
  step and recovery-code hashes. There is no built-in login endpoint;
  `examples/secure-api` composes these helpers into a complete ceremony:
  authenticated `POST /auth/mfa/enroll` (CSRF-protected, duplicate enrollment
  rejected with `409 mfa_already_enrolled`), `POST /auth/login` returning a
  challenge without a cookie for MFA-enabled accounts, and
  `POST /auth/mfa/verify` accepting a TOTP code (6 digits) or recovery code
  (normalized, one-time), consuming the challenge first, enforcing
  `LoginLimiter`, and creating the session + refresh family only on success.
  Enrollment seals the TOTP secret with `TotpSecretCipher` (ephemeral demo
  key) and verification decrypts it with the account subject as AAD.
  It emits `mfa_enrolled`, `mfa_challenge_issued`, `mfa_verified`,
  `mfa_failed`, and `login_succeeded` audit events without secrets.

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
- The example demonstrates the ceremony, but it is still application code:
  production applications must encrypt TOTP secrets at rest, require recent
  re-authentication before enrollment, use a shared store for challenges when
  running multiple instances, and perform recovery-code removal and
  `last_used_step` persistence atomically in their database (the example uses
  a process-local write lock; concurrent double use across instances remains
  the application's responsibility).
