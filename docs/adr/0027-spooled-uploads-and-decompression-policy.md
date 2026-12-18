# ADR-0027: Disk-spooled uploads, upload validation, and no request decompression

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Sefir maintainers

## Context

`Multipart` buffered every part in memory. The roadmap and threat model asked
for disk-spooled/streaming file handling with cleanup, content/filename
validation helpers, and an explicit decompression-bomb decision.

## Decision

- Add `SpooledMultipart` in `sefir-core` (re-exported by facade/prelude) with
  `SpooledMultipartConfig` state (`directory` default `<temp_dir>/sefir-uploads`,
  32 fields, 128-byte names, 255-byte filenames, 64 KiB text parts, 8 MiB file
  parts, 16 MiB total). Text parts stay bounded in memory; file parts stream
  chunk-by-chunk to uniquely named `upload-<uuid>.part` files created with
  `0600` permissions on Unix. Part fetch, limit errors, truncation, and I/O
  failures match `Multipart`'s 400/413/415/422 Problem Details mapping.
- `SpooledFile` owns its temporary path and removes it on `Drop` unless
  `persist(destination)` succeeds (rename with copy+remove fallback). It
  exposes metadata, `read_prefix(max_bytes)` for magic inspection, and
  `safe_file_name()`.
- Add `FileKind` (`Png`, `Jpeg`, `Gif`, `Webp`, `Pdf`, `Zip`, `Gzip`, `Mp4`),
  `detect_file_kind`, `sanitize_file_name`, and `validate_upload_content`:
  sanitize strips `/`/`\\` path components, control/NULs, trims dots/spaces,
  limits to 128 chars, and falls back to `upload`; validation checks magic
  bytes against an allowlist, rejects unknown/disallowed content with
  `422 unsupported_file_content`, rejects concrete declared MIME mismatches
  with `422 content_type_mismatch`, and tolerates absent or
  `application/octet-stream` declared types.
- Request decompression is explicitly **not supported**: `sefir-security`
  rejects any non-empty/non-`identity` `Content-Encoding` header (including
  repeated headers) with `415 unsupported_content_encoding` Problem Details
  before handlers/extractors run. This removes the decompression-bomb attack
  surface without adding a compression dependency; reverse proxies should also
  enforce compressed-body policy.
- Route macros detect `SpooledMultipart` like `Multipart` for OpenAPI
  `multipart/form-data` request bodies; add a `multipart` fuzz target to the
  nightly workflow.

## Consequences

- Integration tests cover spooling/cleanup on success and failures, safe
  filename handling, content-type/magic mismatch, per-file/field/total limits,
  persist, compressed-body 415 rejection, Debug redaction, and OpenAPI body
  metadata.
- Temporary file cleanup is on drop/persist in-process; crash cleanup, malware
  scanning, quarantine storage, and final destination authorization remain
  application/operator responsibilities. The temp directory must be writable
  and should be on a dedicated volume with appropriate permissions. `SpooledFile`
  uses synchronous small reads for `read_prefix` and synchronous rename/copy
  cleanup on drop; handlers should not hold large numbers of spooled files open
  under low-latency constraints.
