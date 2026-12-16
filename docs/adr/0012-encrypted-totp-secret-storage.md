# ADR-0012: Encrypted TOTP secret storage

- **Status:** Accepted
- **Date:** 2026-12-16
- **Deciders:** Sefir maintainers

## Context

TOTP enrollment produces a long-lived shared secret that is equivalent to a
second-factor credential. Storing it in plaintext in an application database or
memory dump exposes every enrolled account if the store leaks. Sefir already
provides TOTP enrollment/verification and recovery-code hashing, but left
encryption entirely to the application without a tested primitive. The
framework must not invent cryptography and must bind ciphertexts so a secret
cannot be transplanted between accounts.

## Decision

- Add `TotpSecretCipher` to `sefir-auth` using RustCrypto
  `chacha20poly1305` 0.11 with the `zeroize` feature and the
  `XChaCha20Poly1305` construction (256-bit key, 192-bit random nonce,
  Poly1305 tag).
- `TotpSecretCipher::generate()` creates a random 32-byte key from the OS RNG;
  `from_base64` loads a key from a secret manager/environment; `key_base64()`
  exports it wrapped in `Secret<String>` so `Debug`/`Serialize` redact it. The
  key and `Debug` output of the cipher are redacted, and key material is
  zeroized on drop.
- `seal(subject, plaintext)` generates a fresh random nonce per value and
  encrypts with associated data `b"sefir-totp-secret-v1:" || subject`. The
  output format is `v1:<base64url(nonce || ciphertext || tag)>`.
- `open(subject, sealed)` validates the version prefix and encoding, rejects
  short payloads, authenticates the tag with the same subject AAD, and returns
  the plaintext wrapped in `Secret<String>`. Wrong key, wrong subject,
  tampered ciphertext, malformed base64, or non-UTF-8 plaintext return
  `AuthError::Mfa` without including secret material in the error.
- `examples/secure-api` stores sealed TOTP secrets in its in-memory MFA factor
  records and decrypts only inside TOTP verification. The demo cipher key is
  ephemeral per process; production deployments must persist/load the key from
  a secret manager or KMS, restrict access, and plan re-encryption for key
  rotation.

## Consequences

- Unit tests cover round-trip, unique nonces, subject binding, wrong-key
  rejection, ciphertext tampering, malformed/unsupported values, key export
  round-trip, whitespace tolerance, invalid key lengths/encoding, and
  redaction of keys/errors.
- Applications remain responsible for key lifecycle: storage outside the
  database, access control, backup, and rotation (there is no multi-key
  keyring or automatic re-encryption yet). Changing the subject for an account
  invalidates decryption unless the secret is re-sealed.
- Recovery codes remain SHA-256 hashes (96-bit random codes); this ADR covers
  the TOTP shared secret only.
