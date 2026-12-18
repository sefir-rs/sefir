# ADR-0014: Bounded multipart/form-data uploads

- **Status:** Accepted
- **Date:** 2026-12-18
- **Deciders:** Sefir maintainers

## Context

Modern APIs need file and mixed text/file uploads. Sefir previously had JSON,
query, path, and state extractors plus body limits, but no multipart parser or
upload policy: an application would have to pull in framework-specific body
handling, parse boundaries manually, and invent its own Problem Details and
OpenAPI representation. Multipart requests are also a resource-consumption
risk (many parts, huge field values, long names, aggregate size) and commonly
contain binary data that must not leak into `Debug` logs.

## Decision

- Enable Axum's `multipart` feature (backed by `multer`) in the workspace's
  pinned dependency and add a first-class `Multipart` extractor in
  `sefir-core`, re-exported by the `sefir` facade and prelude.
- [`MultipartLimits`] registers through `App::state(MultipartLimits { ... })`
  and defaults to:
  - `max_fields = 32` (text and file parts combined);
  - `max_field_name_bytes = 128`;
  - `max_file_name_bytes = 255`;
  - `max_text_field_bytes = 64 KiB` (parts without a filename);
  - `max_file_bytes = 8 MiB` (parts with a filename);
  - `max_total_bytes = 16 MiB` across all decoded parts.
  The existing security body-limit layer still caps the raw request body
  (2 MiB default), and a route can raise/lower it with `body_limit = <bytes>`.
- The extractor pre-validates that `Content-Type` is `multipart/form-data`
  with a non-empty `boundary`, then reads fields one at a time (streaming
  chunks from the parser into a bounded per-field buffer) and enforces all
  limits before storing `Bytes` in memory. It never spools to disk.
- Errors are RFC 9457 Problem Details:
  - missing/non-multipart Content-Type → `415 unsupported_media_type`;
  - missing boundary, malformed/truncated stream, missing part name, or body
    limit failure in the parser → `400 invalid_multipart` (or `413` when the
    body-limit layer reports `Payload Too Large`);
  - field count/name/filename/per-field/total limit violations → `413
    payload_too_large` with a detail naming the violated limit;
  - explicit text decoding of non-UTF-8 bytes via `MultipartField::text()` →
    `422 invalid_field_encoding`.
- API: `Multipart(pub Vec<MultipartField>)` with helpers `fields`, `len`,
  `is_empty`, `get`, `get_all`, `file`, and `text`; `MultipartField` exposes
  `name`, `file_name`, `content_type`, `bytes`, `len`, `is_empty`, `is_file`,
  and `text`. `Debug` for both prints metadata only (never field bytes).
- Route macros detect a `Multipart` handler argument and mark the OpenAPI
  operation request body as `multipart/form-data` with a generic object schema
  (`additionalProperties: true`, binary file hint). The MCP route metadata
  exposes the same request body schema.
- `TestRequest::multipart(boundary, body)` sets the raw multipart body and
  Content-Type for integration tests.

## Consequences

- Uploads are bounded in memory and rejected fail-closed with typed Problem
  Details; applications do not need to hand-roll multipart plumbing.
- The entire form is buffered in memory for the handler. Very large or
  disk-backed uploads, streaming processing per part, and storage drivers are
  still application/custom code; route body_limit and `MultipartLimits` bound
  the risk. Applications must still validate file contents, MIME types
  (Content-Type is client-supplied), filenames for storage paths, and malware.
- Request decompression is not implemented, so compressed upload bodies are
  not accepted; reverse proxies should also enforce an upload limit.
- Integration tests cover valid text/file/repeated fields, metadata/Debug
  redaction, OpenAPI `multipart/form-data`, wrong/missing Content-Type,
  malformed/truncated bodies, every limit violation, route `body_limit`, empty
  forms, missing required parts, and invalid UTF-8 text.
