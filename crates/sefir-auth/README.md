# sefir-auth

Authentication, sessions, JWT/JWKS, API keys and authorization for Sefir.

Argon2id password hashing, asymmetric-only JWT/JWKS verification, opaque sessions with CSRF protection, hashed API keys, rotating refresh tokens, RBAC helpers, MFA (TOTP and recovery codes), and audit sinks. Enable it through the `auth` feature of [`sefir`](https://crates.io/crates/sefir).

Optional features: `oidc`, `redis-store`, `sea-orm-store`, `audit-forward`.

> Sefir is pre-1.0 and has not been independently audited. The API may change between minor releases.

## Links

- Repository: <https://github.com/sefir-rs/sefir>
- Documentation: <https://docs.rs/sefir-auth>
- Changelog: <https://github.com/sefir-rs/sefir/blob/main/CHANGELOG.md>
- Security policy: <https://github.com/sefir-rs/sefir/blob/main/SECURITY.md>

## License

Licensed under either of Apache License, Version 2.0 or MIT license at your option.
