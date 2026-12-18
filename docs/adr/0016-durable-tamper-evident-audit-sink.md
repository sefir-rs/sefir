# ADR-0016: Durable, tamper-evident file audit sink

- **Status:** Accepted
- **Date:** 2026-12-18
- **Deciders:** Sefir maintainers

## Context

`AuditSink` only shipped in-memory (`MemoryAuditSink`) and no-op sinks, so
authentication events were lost on restart and had no integrity evidence.
Production deployments need a durable sink that works without an external
service, detects log tampering, keeps HMAC keys out of logs, and fails closed
when the audit trail cannot be written.

## Decision

- Add `FileAuditSink` and `AuditFileReport` to `sefir-auth` (re-exported by
  `sefir`/prelude), writing append-only JSON Lines (`seq`, `event`,
  `prev_hmac`, `hmac`) with `HMAC-SHA256` (RustCrypto `hmac` 0.13 + existing
  `sha2` 0.11). The MAC covers a domain separator, 8-byte big-endian sequence,
  previous HMAC, and canonical serialized `AuditEvent`. The first record chains
  from `genesis-v1`.
- `FileAuditSink::generate_key()` creates a 32-byte random key wrapped in
  `Secret<String>` (redacted `Debug`, zeroized on drop); keys shorter than 32
  bytes are rejected. Operators must store it in a secret manager/KMS.
- `FileAuditSink::open(path, key)` verifies any existing chain before opening
  for append (sequence continuity, previous-HMAC linkage, constant-time HMAC
  comparison); corruption fails closed with `AuthError::Store` and no
  truncation/overwrite. Missing files are created with mode `0600` on Unix.
- `AuditSink::record` is process-synchronized by a mutex; each event is
  serialized, appended, and `sync_data()`-flushed. After any write or
  serialization failure the sink records `last_error`, logs server-side, turns
  unhealthy (`is_healthy == false`), and drops later records rather than
  appending after a possible partial line. Health/metrics accessors:
  `is_healthy`, `last_error`, `records_written`, `path`. Real-time alerting
  should watch those plus error logs.
- `FileAuditSink::verify_file(path, &key)` / `AuditFileReport { records,
  last_seq, last_hmac }` verify a file independently and expose a tail anchor.
- `Debug` of the sink prints path/record count/health only; tests assert the
  key never appears in records or debug output.

## Consequences

- Edits to an event, deleting/reordering non-tail lines, changing sequence or
  metadata, or using the wrong key fail verification; concurrent writes in one
  process maintain a valid chain. Truncating the **tail** leaves a valid
  prefix, so deployments should periodically ship `last_seq`/`last_hmac` to an
  external anchor (metrics/log pipeline) to detect rollback/truncation.
- The sink assumes a **single writing process** per file. Multiple processes
  or hosts appending concurrently are not coordinated (no file locking) and
  will corrupt the chain; use separate files per process or a future shared
  sink/collector.
- HMAC keys have no rotation mechanism in this file format; rotate by starting
  a new file/key while anchoring the old tail. `sync_data()` per event is a
  deliberate durability/latency trade-off; high-throughput deployments should
  add a batched/forwarding sink.
- Tests cover chain verification, reopen/append, wrong key, reordering,
  middle-line deletion, event edits, valid-prefix truncation + anchor
  difference, key validation, missing files, redaction, and 4-thread
  concurrent appends.
