# Authentication

Enable the default `auth` feature and register an `AuthService`:

```rust
# extern crate sefir;
use std::sync::Arc;
use sefir::prelude::*;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let sessions = SessionManager::in_memory(SessionConfig::default())?;
let auth = AuthService::new()
    .with_sessions(sessions)
    .with_audit_sink(Arc::new(MemoryAuditSink::new()));
let app = App::new().auth(auth);
# let _ = app;
# Ok(())
# }
```

Included primitives:

- Argon2id password hashing with OWASP minima, dummy verification for unknown
  users, rehash checks, and startup calibration (`Argon2Calibration`).
- Asymmetric JWT/JWKS verification and issuance with pinned algorithms,
  required `kid`/`typ`, claim validation, and JWKS rotation.
- Opaque server-side sessions with hashed tokens, `__Host-` secure cookie
  defaults, sliding + absolute expiry, revocation, and per-session CSRF
  tokens required on unsafe methods.
- Hashed API keys (`sfk_<id>_<secret>`) with roles, scopes, expiry, and
  revocation.
- `AuthUser` / `OptionalAuthUser` extractors, `Rbac`, ownership helpers.
- Rotating refresh tokens with family revocation on reuse and linked-session
  revocation.
- Audit hooks (`AuditSink`, `AuditEvent`) without secrets.
- MFA helpers: TOTP (RFC 6238, replay-step tracking), recovery codes,
  single-use MFA challenges, and `TotpSecretCipher` (XChaCha20-Poly1305 with
  subject-bound AAD) for encrypting TOTP secrets at rest.
- Optional OIDC Authorization Code + PKCE client (`oidc` feature) with callback
  query parsing, single-use `OidcTransactionStore` helpers, and RSA/EC/EdDSA
  fixture coverage; provider refresh/back-channel logout are application-owned.
- Per-account login throttling (`LoginLimiter`; shared `RedisLoginLimiter`
  and `PostgresLoginLimiter`).
- Shared single-use MFA challenges (`MfaChallengeService` with
  `RedisMfaChallengeStore`/`PostgresMfaChallengeStore`), recent-auth windows
  (`RedisRecentAuth`/`PostgresRecentAuth`), and Redis/PostgreSQL session,
  refresh-token, and API-key stores for multi-instance deployments.

See `examples/secure-api` for a complete password → MFA → session flow with
an embedded admin panel at `/admin`.
