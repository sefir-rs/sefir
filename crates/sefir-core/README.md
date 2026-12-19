# sefir-core

Core extractors, validation, schema, error and routing primitives for Sefir.

Most applications should depend on [`sefir`](https://crates.io/crates/sefir), which re-exports this crate. Depend on `sefir-core` directly only when building a library that needs the extractors (`Json`, `Path`, `Query`, `State`, `Validated`), the `ApiError` Problem Details type, or `Secret<T>`.

> Sefir is pre-1.0 and has not been independently audited. The API may change between minor releases.

## Links

- Repository: <https://github.com/sefir-rs/sefir>
- Documentation: <https://docs.rs/sefir-core>
- Changelog: <https://github.com/sefir-rs/sefir/blob/main/CHANGELOG.md>
- Security policy: <https://github.com/sefir-rs/sefir/blob/main/SECURITY.md>

## License

Licensed under either of Apache License, Version 2.0 or MIT license at your option.
