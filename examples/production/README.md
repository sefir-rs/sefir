# Sefir production example

Production-oriented Sefir API template:

- PostgreSQL via `sefir-data` (SeaORM `Database`, `Tx`, SQL migrations)
- Login/logout/me with Argon2id password hashing, opaque sessions, and CSRF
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
user, then remove them from the environment.

## Production checklist

- Use a strong random secret and a durable session/auth store (the template
  uses in-memory sessions as a starting point).
- Set `SEFIR_ENV=production`, `SEFIR_ALLOWED_HOSTS`, and either
  `SEFIR_ASSUME_HTTPS=true` or `SEFIR_TRUSTED_PROXIES` at your TLS proxy.
- Run migrations as a deployment step and back up PostgreSQL.
- Replace `MemoryAuditSink` with a durable audit sink and ship logs/metrics.
- Protect `/metrics` at the edge or network layer.
