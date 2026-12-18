CREATE TABLE IF NOT EXISTS sefir_idempotency_keys (
    scope_key TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    state SMALLINT NOT NULL CHECK (state IN (0, 1)),
    response TEXT,
    ttl_secs BIGINT NOT NULL CHECK (ttl_secs > 0),
    expires_at BIGINT NOT NULL,
    created_at BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS sefir_idempotency_keys_expires_idx
    ON sefir_idempotency_keys (expires_at);
