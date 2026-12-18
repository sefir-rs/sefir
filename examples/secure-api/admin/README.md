# Sefir Admin template

A ready-to-customize admin console embedded in the `secure-api` example.

- **UI kit:** React 19, Vite, TypeScript, Tailwind CSS v4, shadcn/ui-style
  components on Radix Dialog, and Lucide icons. Self-hosted (no CDN requests).
- **Design:** responsive sidebar/topbar shell, light/dark themes, English and
  Turkish localization (`LocaleToggle`, persisted in `localStorage`, locale-
  aware date/relative-time formatting), sign-in with single-use MFA challenge
  step, overview cards, users (create/edit/delete dialogs), sessions,
  refresh-token families, API keys, and a filterable audit log.
- **Served from Sefir:** the built bundle is committed in `dist/` and embedded
  in `examples/secure-api` (`include_str!`/`include_bytes!`), so
  `cargo run -p sefir-example-secure-api` works without Node. Open
  <http://127.0.0.1:3000/admin> and sign in as `admin` /
  `admin-demo-password`.

> **Demo only.** The panel talks to the in-memory `secure-api` example. Admin
> accounts are fixed demo users, secrets are in memory, and the admin APIs are
> reference endpoints, not a production IAM product.

## Develop

```bash
# Terminal 1: API on http://127.0.0.1:3000
cargo run -p sefir-example-secure-api

# Terminal 2: Vite dev server on http://127.0.0.1:5173/admin/
cd examples/secure-api/admin
npm ci
npm run dev
```

The dev server proxies `/auth`, `/todos`, `/docs`, `/openapi.json`, and
non-HTML `/admin/*` API calls to `127.0.0.1:3000`.

## Build and embed

```bash
cd examples/secure-api/admin
npm run build   # type-checks and writes dist/
```

`npm run build` emits stable asset names (`dist/assets/app.js`,
`dist/assets/app.css`, `dist/assets/sefir-icon.svg`) because the Rust example
embeds those exact files. Commit `dist/` after a source change; CI rebuilds the
admin and fails if `dist/` is stale.

## Browser smoke test (optional)

Requires Chrome/Chromium (`CHROME_PATH` overrides `/usr/bin/google-chrome`) and
a running example server:

```bash
npm run smoke
```

It signs in as the demo admin, toggles English/Turkish, creates and deletes a
user through the recent-auth-gated Users dialog flow, visits every page,
creates and revokes an API key through the dialog flow, filters the audit log,
toggles the theme, checks the mobile drawer, and signs out.

## Security notes

- **Server-side authorization:** every `/admin/*` API handler calls
  `AuthUser::require_role("admin")`; the UI only hides controls. Non-admin
  sessions get `403`, missing/invalid credentials get `401`.
- **Same-origin session + CSRF:** the panel does not store bearer tokens. It
  uses the opaque session cookie and sends the per-session CSRF token in
  `X-CSRF-Token` on unsafe requests. The CSRF token is kept in memory and
  `sessionStorage` (never `localStorage`) so a same-tab reload keeps working;
  it is cleared on logout and on `401`/`csrf_failed`, and the refresh token
  returned by `/auth/login` is discarded by the frontend.
- **CSP:** `/admin` and SPA fallback responses carry
  `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'` with `Cache-Control: no-store`.
  Hashed assets are immutable-cached and `X-Content-Type-Options: nosniff` is
  set. Missing assets under `/admin/assets/` return a Problem Details `404`
  instead of the SPA shell. Dialogs use non-modal Radix primitives plus a
  local overlay, `#root.inert`, scroll-lock class, and Tab focus loop, because
  Radix's modal scroll-lock injects an inline `<style>` element that a strict
  `style-src 'self'` CSP blocks (and no inline styles are used anywhere).
- **Recent re-authentication:** sensitive mutations (API key create/revoke,
  session revoke, refresh-family revoke, user create/update/delete) return `403 reauthentication_required`
  until the session is freshly confirmed; the SPA opens a password dialog
  (and a second-factor step if the account has MFA) via `/auth/reauthenticate`
  and `/auth/reauthenticate/mfa`, then retries the original action. Read-only
  admin lists do not require re-authentication. See ADR-0015.
- **Secrets:** raw API keys are returned once by `POST /admin/api-keys` and
  shown in a one-time dialog; list responses contain only public ids, roles,
  scopes, and timestamps (no hashes or raw keys). TOTP secrets are never
  exposed through admin endpoints. Admin actions (`session_revoked`,
  `refresh_family_revoked`, `api_key_created`, `api_key_revoked`,
  `user_created`, `user_updated`, `user_deleted`) are audited
  with the actor as `subject` and the public target id as `target`.
- **Routing:** the SPA uses hash routes (`/admin#/sessions`, ...) so arbitrary
  deep links never shadow `/admin/*` API routes.
- **XSS:** React escapes rendered data by default and the strict CSP blocks
  inline scripts. Never store the CSRF token or other secrets in `localStorage`,
  and re-check any custom HTML rendering you add.
- **Production:** replace the in-memory stores, use `SessionConfig::default()`
  (`__Host-` secure cookies) behind HTTPS, remove demo credentials/hints,
  require recent re-authentication for admin actions, wire a durable audit
  sink, and build with `App::validate_production()` passing. The demo `admin`
  role can issue keys with any demo role; restrict this in real deployments.
