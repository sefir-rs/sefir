# Observability

Enable the `observe` feature and call `App::observe(...)`:

```rust
use sefir::prelude::*;

let app = App::new().routes(routes![/* handlers */]).observe(
    ObserveConfig::new()
        .health_check("database", || async { Ok(()) }),
);
```

Defaults:

- `GET /metrics` — Prometheus text exposition (0.0.4): request counts by method
  and status, in-flight gauge, latency histogram, plus custom counters/gauges
  via `Metrics::increment_counter` / `Metrics::set_gauge`.
- `GET /healthz` — liveness, always `200 {"status":"ok"}`.
- `GET /readyz` — runs registered checks; `200` when healthy, `503` with
  per-check details otherwise.

Paths can be customized or disabled through `ObserveConfig`. Storage logs are
structured through `tracing`; request IDs are returned on every response.
