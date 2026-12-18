# Secure API example

A small in-memory Todo API that demonstrates Sefir's authentication and
authorization pieces together:

- Argon2id password verification with dummy verification for unknown users
- Per-account login lockout (5 failed attempts within 15 minutes locks that
  account for 15 minutes and returns `429 login_throttled`; unknown usernames
  behave the same, other accounts are unaffected)
- TOTP MFA enrollment (`POST /auth/mfa/enroll` returns secret, `otpauth://`
  URL, and 10 recovery codes once) and a login ceremony where MFA-enabled
  accounts get a single-use challenge (no session cookie) and complete login
  at `POST /auth/mfa/verify` with a TOTP or recovery code; TOTP steps and
  recovery codes cannot be reused
- Opaque session cookie (`HttpOnly`, `SameSite=Lax`, local-development config)
- Per-session CSRF token required in `X-CSRF-Token` for unsafe methods
- Refresh-token rotation with **reuse detection** and linked sessions:
  rotation retires the previous session and issues a new one; replaying a
  consumed token revokes the whole token family and every linked session
- RBAC (`member`, `viewer`, `admin`) and ownership checks (`404` for another
  user's todo, so existence is not disclosed)
- Auth audit events (`login_succeeded`, `authentication_succeeded`,
  `csrf_failed`, `refresh_reuse_detected`, `mfa_enrolled`, `mfa_verified`,
  `mfa_failed`, `session_revoked`, `refresh_family_revoked`, `api_key_created`,
  `api_key_revoked`, ...), filterable by admins
- Recent re-authentication (`POST /auth/reauthenticate`, plus optional MFA
  step at `/auth/reauthenticate/mfa`): sensitive admin mutations and MFA
  enrollment require confirmation within 5 minutes; otherwise `403
  reauthentication_required`; `examples/secure-api/admin` prompts and retries
- Admin APIs protected by `require_role("admin")`: summary counts, users with
  MFA state, sessions (list/revoke), refresh-token families (list/revoke),
  API keys (list/create with one-time raw key/revoke), and audit filtering;
  issued API keys authenticate on `/todos`
- **MCP endpoint** at `POST /mcp` for AI coding assistants (enable `mcp`
  feature; read-only `list_routes`, `get_route`, `get_openapi`,
  `framework_info` tools plus `sefir://` resources/prompt); ready Streamable
  HTTP client entries are in [`.mcp.json`](.mcp.json) (including the optional
  third-party `rust-mcp-server` dev tools when installed); see the root README
  and ADR-0013
- **Admin panel template** at `/admin` (English/Turkish localization,
  recent-auth-gated user create/edit/delete dialogs, paginated admin lists,
  React 19 + Vite + Tailwind v4 +
  shadcn-style Radix/Lucide components), embedded in the binary with strict
  self-only CSP and light/dark responsive UI; see
  [`admin/README.md`](admin/README.md)
- Security middleware: host allowlist, security headers, request IDs, body
  limits, timeout, global rate limit, panic catching
- OpenAPI document and Scalar docs page

> **Demo only.** Stores are in-memory, cookies are not `Secure`, demo passwords
> are public, and the docs page is enabled. Do not deploy this file as-is.

## Run

```bash
cargo run -p sefir-example-secure-api
```

Open <http://127.0.0.1:3000/admin> for the admin panel (sign in as `admin` /
`admin-demo-password`), <http://127.0.0.1:3000/docs> for the API docs, or
<http://127.0.0.1:3000/openapi.json> for the schema. Demo accounts:

| Username | Password | Roles |
|---|---|---|
| `alice` | `alice-demo-password` | `member` |
| `bob` | `bob-demo-password` | `member` |
| `viewer` | `viewer-demo-password` | `viewer` (read-only) |
| `admin` | `admin-demo-password` | `admin` |

## Walkthrough (curl + jq)

```bash
BASE=http://127.0.0.1:3000
JAR=/tmp/sefir-demo.cookies

# 1. Log in. Keep csrfToken and refreshToken out of logs in real clients.
LOGIN=$(curl -sS -c "$JAR" -X POST "$BASE/auth/login" \
  -H 'content-type: application/json' \
  -d '{"username":"alice","password":"alice-demo-password"}')
CSRF=$(printf '%s' "$LOGIN" | jq -r .csrfToken)
REFRESH1=$(printf '%s' "$LOGIN" | jq -r .refreshToken)

# 2. Create a todo. Session cookies alone are not enough: CSRF is required.
TODO_ID=$(curl -sS -b "$JAR" -X POST "$BASE/todos" \
  -H 'content-type: application/json' \
  -H "x-csrf-token: $CSRF" \
  -d '{"title":"Buy milk"}' | jq -r .id)

# 3. List only your own todos (safe GET needs no CSRF token).
curl -sS -b "$JAR" "$BASE/todos" | jq

# 4. Rotate the refresh token and start a fresh session.
REFRESH_RESPONSE=$(curl -sS -c "$JAR" -X POST "$BASE/auth/refresh" \
  -H 'content-type: application/json' \
  -d "{\"refreshToken\":\"$REFRESH1\"}")
REFRESH2=$(printf '%s' "$REFRESH_RESPONSE" | jq -r .refreshToken)
CSRF=$(printf '%s' "$REFRESH_RESPONSE" | jq -r .csrfToken)

# 5. Replay the consumed refresh token -> 401 session_expired, and the whole
#    family (including REFRESH2) is revoked.
curl -sS -i -X POST "$BASE/auth/refresh" -H 'content-type: application/json' \
  -d "{\"refreshToken\":\"$REFRESH1\"}"
curl -sS -i -X POST "$BASE/auth/refresh" -H 'content-type: application/json' \
  -d "{\"refreshToken\":\"$REFRESH2\"}"

# 6. Log out (CSRF required); the session cookie is cleared and revoked.
curl -sS -b "$JAR" -X POST "$BASE/auth/logout" -H "x-csrf-token: $CSRF"
```

## MFA walkthrough (curl + jq)

```bash
# After logging in as alice (before logout), enroll TOTP. The response is the
# only time the secret, otpauth URL, and recovery codes are returned.
ENROLL=$(curl -sS -b "$JAR" -X POST "$BASE/auth/mfa/enroll" \
  -H "x-csrf-token: $CSRF")
SECRET=$(printf '%s' "$ENROLL" | jq -r .secret)
printf '%s' "$ENROLL" | jq '{otpauthUrl, recoveryCodes}'

# Log in again: password succeeds but no cookie is set; the body contains a
# single-use challenge instead.
CHALLENGE=$(curl -sS -X POST "$BASE/auth/login" \
  -H 'content-type: application/json' \
  -d '{"username":"alice","password":"alice-demo-password"}' | jq -r .challenge)

# Compute the current 6-digit TOTP from the secret (for example with a small
# Rust helper using sefir::generate_totp, or an authenticator app's manual
# entry). Then verify the challenge to receive the session cookie:
CODE=123456
curl -sS -c "$JAR" -X POST "$BASE/auth/mfa/verify" \
  -H 'content-type: application/json' \
  -d "{\"challenge\":\"$CHALLENGE\",\"code\":\"$CODE\"}" | jq

# A recovery code can be submitted in the same field once; it is consumed.
```

Notes:

- Refresh tokens are returned in the JSON body to keep the flow explicit for
  API clients. Browser clients should prefer an `HttpOnly` cookie for refresh
  tokens once a CSRF strategy for the refresh endpoint is added; treat the
  returned tokens like passwords.
- Logout revokes the current session; clients must discard their refresh token.
  Revoking a refresh family on logout-all is available through
  `RefreshTokenManager::revoke_family`.
- The MFA demo seals TOTP secrets with `TotpSecretCipher` using an ephemeral
  per-process key, does not require recent re-authentication for enrollment,
  and keeps challenges in-process. Production apps must persist/load the
  encryption key from a secret manager or KMS, plan rotation re-encryption, use
  a shared challenge store with atomic consume and recovery-code removal, and
  consider requiring MFA for sensitive roles.
- For production, replace in-memory stores with database-backed
  `SessionStore`/`RefreshTokenStore` implementations, use
  `SessionConfig::default()` (secure `__Host-` cookies) behind HTTPS, configure
  real host allowlists, remove `.docs(...)` or protect it, and call
  `app.validate_production()`.
