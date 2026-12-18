# Load and soak methodology

The in-memory router benchmark (`v0.1-in-memory.md`) is a microbenchmark. For
release evidence run end-to-end load/soak against a real server process:

1. Start a disposable PostgreSQL/Redis (Docker Compose in `examples/production`
   or `examples/secure-api` with `REDIS_URL`).
2. Build with `cargo build --release -p sefir-example-production` (or
   `sefir-example-secure-api` for auth flows) and serve behind a documented
   bind address.
3. Run `scripts/load-soak.sh http://127.0.0.1:3000 300 32` with `oha` installed,
   capture `oha` JSON output, `/metrics` before/after, RSS/fd/connection counts,
   and application logs.
4. Repeat for a 4-hour soak against authenticated endpoints using a small
   scripted client (login → session/CSRF → refresh rotation → logout) while
   watching memory, DB pool acquire errors, Redis errors, and p95/p99 latency.
5. Record date, commit SHA, machine/container limits, durations, throughput,
   error rate, latency percentiles, memory/fd growth, and any recovery actions
   in release evidence. Do not claim sustained evidence from a short local run.

CI does not run multi-hour load/soak jobs; the `#[ignore]` example test
`soak_many_requests_stay_consistent` is a quick in-memory smoke for local use.
