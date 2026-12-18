-- Sefir auth stores (PostgreSQL). Apply with `sefir_data::Database::migrate`
-- or call `sefir_auth::ensure_auth_schema(&db)`. All columns contain hashes,
-- public identifiers, JSON role/scope lists, and Unix-second timestamps; raw
-- session tokens, refresh tokens, and API keys are never stored.

CREATE TABLE IF NOT EXISTS sefir_sessions (
  token_hash TEXT PRIMARY KEY,
  id TEXT NOT NULL UNIQUE,
  subject TEXT NOT NULL,
  roles TEXT NOT NULL,
  scopes TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  last_seen_at BIGINT NOT NULL,
  idle_expires_at BIGINT NOT NULL,
  absolute_expires_at BIGINT NOT NULL,
  csrf_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sefir_refresh_tokens (
  token_hash TEXT PRIMARY KEY,
  family_id TEXT NOT NULL,
  subject TEXT NOT NULL,
  roles TEXT NOT NULL,
  scopes TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  consumed_at BIGINT NULL,
  replaced_by TEXT NULL,
  revoked_at BIGINT NULL,
  session_id TEXT NULL
);

CREATE INDEX IF NOT EXISTS sefir_refresh_tokens_family_idx
  ON sefir_refresh_tokens (family_id);

CREATE TABLE IF NOT EXISTS sefir_api_keys (
  id TEXT PRIMARY KEY,
  key_hash TEXT NOT NULL,
  subject TEXT NOT NULL,
  roles TEXT NOT NULL,
  scopes TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NULL
);
