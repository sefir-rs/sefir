# ADR-0025: Secret-key provider, TOTP key rotation, and audit key rotation

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Sefir maintainers

## Context

`TotpSecretCipher` used one unversioned key and had no rotation/re-encryption
helper; applications loading keys from a secret manager/KMS had no provider
boundary. `FileAuditSink` could not rotate its HMAC key without abandoning
history, and remote/batched forwarding was undocumented.

## Decision

- Add `SecretKeyProvider` (`active_key(purpose) -> VersionedKey`,
  `key(purpose, version) -> Option<Secret<Vec<u8>>>`) plus redacted
  `VersionedKey` and `InMemoryKeyProvider` (explicit per-purpose versions,
  activation, validation, redacted `Debug`). KMS/secret-manager integrations
  implement the trait; missing active keys fail closed and unknown versions
  return `Ok(None)`.
- Add `VersionedTotpCipher` using provider purpose `totp-secret` (constant
  `TOTP_SECRET_KEY_PURPOSE`). New seals use `v2:<key_version>:<payload>` with
  AAD bound to version and subject. `open` still accepts legacy `v1:` values
  using key version 1, so existing data remains readable during upgrades.
  `key_version` reports the recorded version and `reencrypt(subject, sealed)`
  returns `ReencryptedTotpSecret { sealed, rotated, key_version }`, migrating
  legacy/old-version values to the active key and no-oping when already on the
  active `v2` version. Rotation procedure: load old+new keys with new active →
  re-encrypt records transactionally → retire old key after verification.
- Add `FileAuditSink::rotate_key(path, old_key, new_key)`: fully verifies the
  old chain, re-signs every record with new HMAC chain values preserving
  sequence/events, writes a 0600 temp file in the same directory, fsyncs, and
  atomically renames; any error removes the temp file and leaves the original
  untouched. Callers stop writers/open sinks and reopen with the new key.
- Forwarding design (implementation deferred): application audit events should
  flow through a bounded, non-blocking queue into a background forwarder that
  batches events to a remote collector with retry/backoff; on queue full or
  collector outage it must fail closed or spool to durable local storage, never
  block request handlers, and preserve event ordering plus redaction guarantees.
  Existing `AuditSink` remains the synchronous hook for local sinks.

## Consequences

- Unit tests cover provider validation/redaction, legacy v1 open, v2
  version/subject binding, rotation/re-encryption no-op behavior, and retiring
  old keys; audit tests cover temp-file cleanup, wrong-key refusal, old-chain
  rejection after rotation, and appending under the new key.
- `InMemoryKeyProvider` is for config/test use; production KMS/secret-manager
  providers and multi-record transactional re-encryption remain application
  responsibilities. Audit rotation is a stop-the-world maintenance operation on
  one file; remote/batched forwarding remains a documented design until a
  collector integration is added.
