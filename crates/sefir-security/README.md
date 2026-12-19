# sefir-security

Security headers, host validation, limits and in-memory rate limiting for Sefir.

Applied by default through `App::new()` in [`sefir`](https://crates.io/crates/sefir): security headers, explicit-allowlist CORS, URI/header/body limits, request timeouts, trusted-proxy handling, and rate limiting. The optional `client` feature adds `SafeHttpClient`, an SSRF-resistant outbound HTTP client, and `redis` adds a shared rate limiter.

Optional features: `client`, `redis`.

> Sefir is pre-1.0 and has not been independently audited. The API may change between minor releases.

## Links

- Repository: <https://github.com/sefir-rs/sefir>
- Documentation: <https://docs.rs/sefir-security>
- Changelog: <https://github.com/sefir-rs/sefir/blob/main/CHANGELOG.md>
- Security policy: <https://github.com/sefir-rs/sefir/blob/main/SECURITY.md>

## License

Licensed under either of Apache License, Version 2.0 or MIT license at your option.
