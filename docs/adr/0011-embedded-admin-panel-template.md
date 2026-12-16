# ADR-0011: Embedded admin panel template

- **Status:** Accepted
- **Date:** 2026-12-16
- **Deciders:** Sefir maintainers

## Context

Sefir is a backend framework, but evaluators and teams need a realistic
reference for operating the auth/security primitives: sessions, MFA, refresh
families, API keys, and audit events. Building the admin UI as a separate
frontend with a ready UI kit gives a polished design quickly, while keeping the
core framework free of frontend runtime dependencies. The example binary must
still run with `cargo run` alone for tests and demos, without requiring Node at
runtime.

## Decision

- Build the admin panel as a Vite + React 19 + TypeScript SPA using Tailwind
  CSS v4, shadcn/ui-style components (Radix Dialog, Lucide icons,
  class-variance-authority, tailwind-merge), and the Sefir brand mark. Source
  lives in `examples/secure-api/admin/`.
- The production bundle uses stable asset names and is committed to
  `examples/secure-api/admin/dist/`. `examples/secure-api/src/lib.rs` embeds
  `index.html`, `app.js`, `app.css`, and `sefir-icon.svg` with
  `include_str!`/`include_bytes!` and serves them from `/admin` and
  `/admin/assets/*`. CI rebuilds the UI and fails if `dist/` is stale; Rust
  tests and `cargo run` never need Node.
- Use hash routes (`/admin#/sessions`, ...) so the SPA fallback (`/admin/{*path}`)
  never shadows protected admin API paths such as `/admin/sessions`. Unknown
  `/admin/assets/*` paths return Problem Details `404` instead of the shell.
- Admin API endpoints (all protected by `AuthUser` + `require_role("admin")`):
  `GET /admin/summary`, `GET /admin/users`, `GET /admin/sessions`,
  `DELETE /admin/sessions/{id}`, `GET /admin/refresh-families`,
  `POST /admin/refresh-families/{family_id}/revoke`, `GET /admin/audit`
  (action/outcome/subject/limit filters), `GET /admin/api-keys`,
  `POST /admin/api-keys` (raw key returned once), and
  `DELETE /admin/api-keys/{id}`. List endpoints exclude token/key hashes and
  CSRF hashes.
- `secure-api` enables `AuthService::with_api_keys` so keys created in the
  panel actually authenticate on `/todos`. `ApiKeyManager` now supports
  optional expiry via `issue_at`; demo validation restricts roles to
  `member`/`viewer`/`admin`, scopes to safe ASCII tokens, and expiry to
  1–3650 days.
- Session, refresh, and API-key stores gain snapshot `list` methods for admin
  views; `AuditEvent` gains optional `target` (public id only) and new admin
  audit actions (`session_revoked`, `refresh_family_revoked`,
  `api_key_created`, `api_key_revoked`). `RefreshTokenManager::revoke_family`
  now also revokes linked sessions.
- The frontend keeps the session in the existing opaque `HttpOnly` cookie and
  the CSRF token in memory plus `sessionStorage` (same-tab reload); it discards
  the refresh token from login responses and never uses `localStorage` for
  credentials. Admin HTML responses set a strict self-only CSP
  (`script-src 'self'`, `style-src 'self'`, `frame-ancestors 'none'`, no
  `unsafe-inline`), `Cache-Control: no-store`; hashed assets are immutable and
  `nosniff`. To keep `style-src 'self'` strict with Radix Dialog, the component
  uses non-modal Radix primitives plus a local overlay, `#root.inert`, a
  scroll-lock class, and a Tab focus loop instead of Radix's modal scroll-lock
  (which injects an inline `<style>`).
- Branding in `branding/` follows the chosen hexagonal folded-ribbon "S" mark:
  warm orange/amber ribbon with a cyan-teal inner highlight on deep ink, plus
  the `sefir` / `RUST WEB FRAMEWORK` lockup. PNG exports cover GitHub avatars
  and social preview; the SVG is reused as the admin favicon/brand mark, and
  the admin theme uses orange primary, cyan accent, and ink/navy surfaces with
  light/dark variants.

## Consequences

- The panel provides a working reference and design template, not a complete
  IAM product: stores/users/TOTP secrets are in-memory demo data, roles are
  fixed, there is no pagination beyond audit `limit`, no user CRUD, no
  recent-reauth gate for admin key issuance, and the UI copy is English.
- A custom `ApiKeyStore`/`SessionStore`/`RefreshTokenStore` implementation must
  add the new `list`/snapshot methods introduced alongside this ADR.
- `sessionStorage` can be read by XSS, as can any CSRF token in a SPA; the
  CSRF token alone cannot authenticate without the `HttpOnly` session cookie,
  and the strict CSP plus React escaping reduce XSS risk. Applications needing
  stricter isolation can keep the token in memory only and accept re-login on
  reload.
- Admin endpoints add no wildcard permissions: authorization remains explicit
  per handler, and every mutating admin action is audited with actor and
  target. Operators must still harden or replace the example before production
  use (see `examples/secure-api/admin/README.md` and `SECURITY.md`).
