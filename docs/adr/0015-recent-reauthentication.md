# ADR-0015: Recent re-authentication for sensitive actions

- **Status:** Accepted
- **Date:** 2026-12-18
- **Deciders:** Sefir maintainers

## Context

An attacker with a stolen session cookie (or an unattended logged-in admin
browser) could otherwise issue API keys, revoke sessions/refresh families, or
enroll a new MFA factor. Session age alone is weak because sessions slide and
last hours. Sensitive operations need a short **re-authentication window**:
the user confirms their password (and second factor, when enrolled) right before
the action. The framework should provide a tested, bounded tracker for that
window while leaving credential verification and endpoints to applications.

## Decision

- Add `RecentAuth` to `sefir-auth` (re-exported by `sefir`/prelude): an
  in-memory, clone-shared map from public session id to Unix expiry, configured
  with a positive TTL. API: `new(ttl)`, `ttl`, `mark`/`mark_at`,
  `is_fresh`/`is_fresh_at`, `expires_at`, `revoke`, `len`, `is_empty`.
  Expired entries are pruned on `mark_at`; capacity is 100,000 sessions and
  marking new sessions fails closed (`AuthError::Store`) when full after
  pruning. `Debug` exposes no session ids. The tracker does not authenticate;
  callers must verify credentials first.
- `examples/secure-api` configures a 5-minute window (`REAUTH_TTL_SECS = 300`)
  and implements:
  - `POST /auth/reauthenticate` (session + CSRF): verifies the current user's
    password under the per-account `LoginLimiter`; if no MFA factor, marks the
    session and returns `{ reauthenticated, expiresIn, expiresAt }`; if an MFA
    factor exists, returns `{ mfaRequired, challenge, expiresIn }` instead
    without marking.
  - `POST /auth/reauthenticate/mfa` (session + CSRF): consumes a single-use
    challenge, requires it to belong to the caller, verifies TOTP/recovery code,
    then marks the session and returns the success payload. Failed password or
    MFA attempts are throttled and audited (`reauthentication_failed` with
    reason `invalid_password`/`invalid_code`/etc.); success emits
    `reauthenticated` with the session id as public `target` and reason
    `password_reauthenticated`/`mfa_reauthenticated`.
  - Sensitive mutations — `POST /auth/mfa/enroll`, `DELETE /admin/sessions/{id}`,
    `POST /admin/refresh-families/{id}/revoke`, `POST /admin/api-keys`, and
    `DELETE /admin/api-keys/{id}` — require a session principal whose session
    is fresh, returning `403 reauthentication_required` otherwise. Non-session
    principals (JWT/API key) receive `403 reauth_session_required` for these
    actions. Read-only admin lists remain admin-role only.
  - Logout revokes the session's recent-auth entry.
- Admin SPA: `ReauthProvider` wraps authenticated pages; `run(action)` catches
  `403 reauthentication_required`, opens a password/optional-MFA dialog
  (`POST /auth/reauthenticate`, then `/auth/reauthenticate/mfa` if required),
  and retries the original action after success. Nested dialogs are handled by
  reference-counting `#root.inert` in `DialogRuntime`; the reauth dialog stacks
  above other dialogs (`z-[65]`). Mutations in Sessions, Refresh tokens, and
  API keys use `run`; the browser smoke test covers the confirm-and-retry flow.
- Audit actions `reauthenticated` and `reauthentication_failed` are added and
  shown in the admin audit filter.

## Consequences

- Stolen sessions cannot immediately perform sensitive admin/MFA-enrollment
  mutations without the password (and MFA when enrolled). A 5-minute window
  bounds repeated prompts.
- State is process-local; multi-instance deployments need a shared store with
  the same TTL semantics (for example a session-record timestamp or Redis).
  Session revocation/rotation does not automatically delete entries; entries
  expire and are only checked after session authentication succeeds. Logout
  clears the current entry in the example.
- The demo admin account does not enroll MFA, so the panel's MFA re-auth step
  is exercised by backend tests; if an admin enrolls MFA via `/auth/mfa/enroll`
  the dialog automatically switches to the second-factor step.
