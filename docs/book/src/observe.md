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

## OpenTelemetry export (`otel` feature)

Enable facade feature `otel` (implies `observe`) and configure an OTLP/HTTP
JSON collector endpoint:

```rust,no_run
# extern crate sefir;
use sefir::prelude::*;
use std::time::Duration;

let config = ObserveConfig::new()
    .try_otel(
        OtelConfig::new("https://collector.example:4318")
            .service_name("my-api")
            .export_interval(Duration::from_secs(15)),
    )
    .expect("valid OTLP config");
let app = App::new().observe(config);
# let _ = app;
```

The background exporter posts metrics to `<endpoint>/v1/metrics` and buffered
request spans to `<endpoint>/v1/traces`. Incoming W3C `traceparent` headers are
propagated to a new server span and echoed on responses. Custom metric
cardinality is capped at 10,000 series (values truncated to 256 chars); dropped
series are reported in `sefir_metrics_custom_series_dropped_total`. Use
`redact_config_json` for diagnostic config dumps and never log credentials or
request bodies.
