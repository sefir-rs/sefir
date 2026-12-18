-- Single-use MFA login/re-authentication challenges (PostgreSQL). Only
-- SHA-256 token hashes and roles JSON are stored; raw challenge tokens never
-- reach the database.

CREATE TABLE IF NOT EXISTS sefir_mfa_challenges (
  token_hash TEXT PRIMARY KEY,
  subject TEXT NOT NULL,
  roles TEXT NOT NULL,
  expires_at BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS sefir_mfa_challenges_expires_idx
  ON sefir_mfa_challenges (expires_at);

-- Shared recent re-authentication windows (PostgreSQL). Keyed by public
-- session id with an absolute Unix-second expiry.
CREATE TABLE IF NOT EXISTS sefir_recent_auth (
  session_id TEXT PRIMARY KEY,
  expires_at BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS sefir_recent_auth_expires_idx
  ON sefir_recent_auth (expires_at);

-- Shared per-account login throttling/lockout (PostgreSQL). Keys are SHA-256
-- hashes of normalized account identifiers; raw account names are never stored.
CREATE TABLE IF NOT EXISTS sefir_login_throttles (
  account_hash TEXT PRIMARY KEY,
  failures INTEGER NOT NULL,
  window_start BIGINT NOT NULL,
  locked_until BIGINT NOT NULL,
  expires_at BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS sefir_login_throttles_expires_idx
  ON sefir_login_throttles (expires_at);

-- Enrolled MFA factors (PostgreSQL). Secrets are stored sealed by the
-- application cipher; recovery codes are stored as hashes only.
CREATE TABLE IF NOT EXISTS sefir_mfa_factors (
  subject TEXT PRIMARY KEY,
  sealed_secret TEXT NOT NULL,
  last_used_step BIGINT NULL,
  recovery_hashes TEXT NOT NULL,
  enrolled_at BIGINT NOT NULL
);
