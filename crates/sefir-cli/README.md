# sefir-cli

CLI for Sefir: scaffold projects, inspect routes, fetch OpenAPI, diagnose configs, and generate keys.

Install with `cargo install sefir-cli`. The binary is named `sefir`.

```bash
sefir new my-api --template rest
sefir routes
sefir doctor
sefir keygen
```

Templates: `minimal`, `rest`, and `production` (PostgreSQL, Redis, sessions with CSRF, metrics, Docker Compose).

> Sefir is pre-1.0 and has not been independently audited. The API may change between minor releases.

## Links

- Repository: <https://github.com/sefir-rs/sefir>
- Documentation: <https://docs.rs/sefir-cli>
- Changelog: <https://github.com/sefir-rs/sefir/blob/main/CHANGELOG.md>
- Security policy: <https://github.com/sefir-rs/sefir/blob/main/SECURITY.md>

## License

Licensed under either of Apache License, Version 2.0 or MIT license at your option.
