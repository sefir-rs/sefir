# Observability

Enable the `observe` feature and call `App::observe(...)`:

```rust
# extern crate sefir;
use sefir::prelude::*;

#[get("/ping")]
async fn ping() -> Json<&'static str> {
    Json("pong")
}

fn main() {
    let app = App::new().routes(routes![ping]).observe(
        ObserveConfig::new().health_check("database", || async { Ok(()) }),
    );
    let _ = app;
}
```

Defaults:

- `GET /metrics` — Prometheus text exposition (0.0.4): request counts by method
  and status, in-flight gauge, latency histogram, plus custom counters/gauges
  via `Metrics::increment_counter` / `Metrics::set_gauge`.
- `GET /healthz` — liveness, always `200 {"status":"ok"}`.
- `GET /readyz` — runs registered checks; `200` when healthy, `503` with
  per-check status only otherwise. Raw failure details are logged server-side
  and can be exposed explicitly with `ObserveConfig::expose_check_details(true)`
  for trusted/internal callers.

Paths can be customized or disabled through `ObserveConfig`. Storage logs are
structured through `tracing`; request IDs are returned on every response.
