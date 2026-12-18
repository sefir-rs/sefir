# Sefir production example

Production-oriented Sefir API template:

- PostgreSQL via `sefir-data` (SeaORM `Database`, `Tx`, SQL migrations) and
  SeaORM-backed session/refresh-token/API-key stores
- Login/logout/me with Argon2id password hashing, opaque sessions, and CSRF
- Durable HMAC-chained audit file (`FileAuditSink`) with scheduled cleanup for
  expired auth records
- Hardened security middleware (host allowlist, HSTS, rate limit, headers)
- Optional Redis-backed shared rate limiter (set `REDIS_URL`)
- Prometheus metrics at `/metrics`, liveness at `/healthz`, readiness at `/readyz`
- Fail-closed `validate_production()` when `SEFIR_ENV=production`

## Run locally

```bash
cp .env.example .env
# load .env variables into your shell (for example with direnv or export)
createdb sefir  # or use docker compose up -d db
cargo run
```

Set `SEFIR_ADMIN_EMAIL` and `SEFIR_ADMIN_PASSWORD` once to bootstrap an admin
user, then remove them from the environment. Local development without
`SEFIR_AUDIT_KEY` uses an in-memory audit sink; production requires
`SEFIR_AUDIT_KEY` and writes to `SEFIR_AUDIT_FILE` (default
`data/audit.jsonl`).

## Production checklist

- Set `SEFIR_ENV=production`, `SEFIR_ALLOWED_HOSTS`, and either
  `SEFIR_ASSUME_HTTPS=true` or `SEFIR_TRUSTED_PROXIES` at your TLS proxy.
- Generate a strong audit key with `sefir keygen` and provide it through a
  secret manager as `SEFIR_AUDIT_KEY`; persist/back up `SEFIR_AUDIT_FILE` and
  anchor its last sequence/HMAC externally.
- Run migrations as a deployment step and back up PostgreSQL; the runner and
  auth-schema setup are idempotent and protected by a PostgreSQL advisory lock.
- Use a shared Redis-compatible limiter (`REDIS_URL`) for multi-instance rate
  limiting.
- Protect `/metrics` and `/readyz` at the edge or network layer; raw readiness
  check details are redacted by default.
- Replace the demo cleanup interval/admin bootstrap flow with your deployment
  runbook and secret-management process.
