# ADR-0028: OTLP/HTTP JSON export, bounded custom metrics, and debug-settings preflight

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Sefir maintainers

## Context

Sefir exported Prometheus metrics and health endpoints but no OpenTelemetry
metrics/traces, no W3C trace-context propagation, and custom metric labels were
unbounded. `App::validate_production()` checked auth/security/docs/MCP but not
debug-only settings, observability detail exposure, non-TLS OTLP endpoints, or
config dumps containing secrets.

## Decision

- Add `sefir-observe` feature `otel` (facade feature `otel`, implies
  `observe`) with dependencies `reqwest` (rustls) and `getrandom`.
  - `OtelConfig { endpoint, service_name, export_interval, timeout }` validates
    an http/https base endpoint without query/fragment, non-empty service name,
    and positive durations.
  - `OtelExporter::start(metrics, buffer, config)` runs a periodic background
    task (first export after the interval) posting OTLP/HTTP JSON to
    `<endpoint>/v1/metrics` and `<endpoint>/v1/traces`; failures are logged as
    warnings and trace spans are requeued for retry. `export_now`/`export_once`
    provide deterministic one-shot export; `OtelExporter` clones share a
    shutdown handle and `Drop` stops the task.
  - `Metrics::otlp_json(service_name)` encodes resource attributes, cumulative
    HTTP request sums, explicit-bucket latency histograms, in-flight gauge, and
    custom counters/gauges in OTLP JSON with proto3 int64 strings.
  - `TraceContext` parses/generates W3C `traceparent`, generates a child span
    id, and injects/emits headers. `otel_trace_middleware` inserts context in
    request extensions, instruments a `tracing` span with trace/span ids, and
    buffers completed server spans in bounded `OtelTraceBuffer` (2,048 default,
    drops counted) for export to `/v1/traces`. `ObserveConfig::otel/try_otel`
    wires exporter and middleware in `App::observe`; the exporter handle is
    retained in application state.
- Bound custom metric cardinality: `Metrics` caps custom series at 10,000
  (`Metrics::with_max_custom_series`), truncates labels to 16 keys and values
  to 256 chars, drops new series after the cap, counts them in
  `sefir_metrics_custom_series_dropped_total` / `dropped_custom_series()` and
  logs the first/1000th drop.
- Add `DebugSettings` (`echo_internal_errors`, `log_request_bodies`,
  `expose_database_errors`, `allow_insecure_transport`) with
  `production_issues()`, `App::debug_settings(...)`, and include them in
  `App::production_issues()`. `ObserveConfig::production_issues()` flags
  exposed readiness details and non-HTTPS OTLP endpoints, and is included in
  app preflight.
- Add `redact_config_json(&Value)` to recursively replace sensitive-looking
  object keys (`secret`, `password`, `passwd`, `token`, `api_key`, `apikey`,
  `private_key`, `authorization`) with `"[REDACTED]"` for diagnostics/config
  dumps; `Secret<T>` remains the primary type-level protection.
- Log-redaction guidance: span attributes contain only HTTP method/status; do
  not log authorization/cookie headers, tokens, request bodies, or config
  secrets; use `redact_config_json` for diagnostics and `Secret<T>` for stored
  secrets.

## Consequences

- Unit and facade tests cover traceparent parsing/fallback/injection, bounded
  span buffers and cardinality drops, OTLP JSON metrics/histogram encoding,
  mock-collector export of metrics and traces, background exporter integration
  with `App::observe`, config validation, and debug-settings/observe preflight
  issues. Tests use a local mock OTLP HTTP JSON collector (no real collector
  required).
- Exporter auth headers/TLS client certs and protobuf/gRPC OTLP are not
  implemented; use a local TLS-terminating collector sidecar if needed.
  Export failures only log warnings; applications needing durable metric
  delivery should scrape Prometheus or add a collector retry/buffer. Telemetry
  remains opt-in; no instrumentation is enabled unless `ObserveConfig::otel` is
  configured.
