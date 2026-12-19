# sefir-observe

Prometheus metrics, liveness and readiness endpoints for Sefir.

Request metrics in Prometheus text format, `/healthz` and `/readyz` with redacted failure details by default, and optional OTLP/HTTP export behind the `otel` feature. Enable it through the `observe` feature of [`sefir`](https://crates.io/crates/sefir).

Optional features: `otel`.

> Sefir is pre-1.0 and has not been independently audited. The API may change between minor releases.

## Links

- Repository: <https://github.com/sefir-rs/sefir>
- Documentation: <https://docs.rs/sefir-observe>
- Changelog: <https://github.com/sefir-rs/sefir/blob/main/CHANGELOG.md>
- Security policy: <https://github.com/sefir-rs/sefir/blob/main/SECURITY.md>

## License

Licensed under either of Apache License, Version 2.0 or MIT license at your option.
