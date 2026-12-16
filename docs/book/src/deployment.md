# Deployment

Use the `production` template (or `examples/production`) as a starting point:

```bash
sefir new my-service --template production --sefir-path crates/sefir
cd my-service
docker compose up -d db redis
cp .env.example .env
cargo run
```

Checklist:

1. **TLS**: terminate TLS at a proxy you control; configure
   `Security::trusted_proxies` (with `Forwarded`/`X-Forwarded-Proto`) or
   `assume_https(true)` behind a trusted terminator.
2. **Startup guard**: set `SEFIR_ENV=production` and call
   `app.validate_production()?`; treat failure as fatal.
3. **Hosts and CORS**: set an explicit `allowed_hosts` list and explicit CORS
   origins; never combine wildcard origin with credentials.
4. **Rate limiting**: configure `RateLimit` per instance; for multiple
   instances use `RedisRateLimit` (`redis` feature) so counters are shared.
5. **Database**: run `Database::migrate` as a deployment step, keep backups,
   and prefer `Tx` for multi-statement writes and `Preconditions` for
   optimistic concurrency.
6. **Auth**: use production `SessionConfig` defaults, attach an `AuditSink`,
   wrap secrets in `Secret<T>`, and plan a durable session/audit store before
   horizontal scaling.
7. **Observability**: expose `/healthz`, `/readyz`, and `/metrics` only to your
   orchestrator/monitoring network; alert on readiness failures and 5xx rates.
8. **Docs/MCP**: do not ship `.docs(...)` or `.mcp(...)` unprotected in
   production; preflight flags both.
