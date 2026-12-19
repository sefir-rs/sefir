# sefir-data

Database pools, migrations, transactions, pagination, idempotency and ETag helpers for Sefir.

SeaORM-backed `Database`, an async migration runner, the per-request `Tx` extractor, cursor pagination, idempotency-key middleware with memory, PostgreSQL and Redis stores, and ETag preconditions. Enable it through the `data` feature of [`sefir`](https://crates.io/crates/sefir).

Optional features: `postgres`, `redis`.

> Sefir is pre-1.0 and has not been independently audited. The API may change between minor releases.

## Links

- Repository: <https://github.com/sefir-rs/sefir>
- Documentation: <https://docs.rs/sefir-data>
- Changelog: <https://github.com/sefir-rs/sefir/blob/main/CHANGELOG.md>
- Security policy: <https://github.com/sefir-rs/sefir/blob/main/SECURITY.md>

## License

Licensed under either of Apache License, Version 2.0 or MIT license at your option.
