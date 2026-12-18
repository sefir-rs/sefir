# ADR-0030: Batched audit forwarding, MFA factor service, key-ring files, and admin user backend

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Sefir maintainers

## Context

ADR-0025/0029 documented remote audit forwarding and provider-key integration
as design-only, while enrolled MFA factors and admin user CRUD remained
example-owned. These are the last implementable framework gaps before external
release evidence gates.

## Decision

- **Batched audit forwarding (`sefir-auth`):**
  - `BatchedAuditSink` enqueues secret-free `AuditEvent`s on a bounded Tokio
    channel without blocking handlers; overflow/closed queue increments a
    counter and forwards to an optional synchronous `AuditSink` fallback
    (for example `FileAuditSink`) instead of silently dropping.
  - `SpoolingAuditForwarder` wraps any forwarder with a bounded directory of
    `0600` JSON batch files: collector failures persist batches durably,
    later calls replay spooled files oldest-first before new events, full or
    unreadable spools fail closed, and `flush_spool` reports delivery count.
  - `AuditBatchConfig` (`max_batch`, `max_queue`, `flush_interval`) is
    validated; `AuditBatchWorker::run` flushes on full batches, interval ticks,
    and channel close, retrying failed batches on later ticks and reporting
    counts in `AuditBatchReport`.
  - Optional `audit-forward` feature (facade `audit-forward`) adds
    `HttpAuditForwarder` using `SafeHttpClient::post_json` to POST
    `{"events":[...]}` and accept 2xx; transport/SSRF policy is the configured
    client's.
- **MFA factor service (`sefir-auth`):**
  - `MfaFactorRecord`, async `MfaFactorStore` (`create`, `get`,
    `advance_step`, `consume_recovery_hash`, `delete`, `list`),
    `MemoryMfaFactorStore`, and `PostgresMfaFactorStore`
    (`sefir_mfa_factors` table in migration 0002), plus
    `MfaFactorService` for enrollment, sealed-secret storage via the new
    object-safe `TotpSecretProtector` (implemented by `TotpSecretCipher` and
    `VersionedTotpCipher`), atomic TOTP replay prevention, and one-time recovery
    code consumption. `examples/secure-api` now uses this service instead of
    its own `MfaFactor` map; a unique-constraint and optimistic-step/recovery
    test suite covers concurrent updates.
- **Mounted key-ring provider (`sefir-auth`):** `FileSecretKeyProvider` loads
  versioned keys from a JSON file or inline secret-manager value
  (`{"purposes":{"totp-secret":{"active":2,"keys":{"1":"<base64url>",...}}}}`),
  validates versions/base64, and supports atomic `reload` (last valid ring
  stays active on error) for Vault Agent/Kubernetes secret/SOPS sidecars.
- **Admin user backend:** `examples/secure-api` switches users to a mutable
  map and adds recent-admin-gated `POST /admin/users`, `PATCH
  /admin/users/{username}`, and `DELETE /admin/users/{username}` (role
  validation, duplicate/subject conflict, self-demotion/deletion and
  last-admin guards, session/MFA cleanup on delete, `user_created/updated/
  deleted` audit actions). Admin list endpoints accept bounded `limit`/`offset`
  pagination (`limit` 1..=200, default 100; audit default 50) while preserving
  the SPA's existing array response shape.

## Consequences

- Tests cover batch flush/retry/overflow fallback, mock-collector HTTP
  forwarding, MFA enrollment/replay/recovery concurrency, file key-ring
  validation/reload atomicity, and admin user CRUD/pagination/recent-auth
  behavior.
- The reference admin SPA's Users page now wires create/edit/delete dialogs
  (role checkboxes, optional password update, reauth confirm flow, delete
  confirmation) to the new endpoints; the rebuilt `dist` bundle stays committed.
  The panel now supports English and Turkish via `I18nProvider`/`useI18n` and
  `LocaleToggle` (persisted locale, translated shell/pages/dialogs/errors, and
  locale-aware dates/relative times); the browser smoke script exercises the
  language toggle and user CRUD flow. Demo users remain in-memory and the
  production example/template remains a durable backend template without an
  embedded admin UI.
- Cloud KMS SDKs and built-in HTTP MFA endpoints remain application modules;
  `SecretKeyProvider` and `MfaFactorStore` are the integration seams.
