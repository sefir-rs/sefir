# Changelog

All notable changes to Sefir are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
While Sefir is in `0.x`, minor releases may contain breaking changes.

## [Unreleased]

### Added

- Initial workspace: `sefir`, `sefir-core`, `sefir-macros`, and `sefir-openapi`.
- Route attribute macros (`#[get]`, `#[post]`, `#[put]`, `#[patch]`, `#[delete]`)
  with explicit `routes![...]` registration.
- Typed `State`, `Json`, `Path`, `Query`, and `Validated` extractors that return
  RFC 9457 Problem Details on rejection.
- Derive macros for runtime validation (`Validate`) and JSON Schema (`Schema`)
  from a single set of `#[validate(...)]` constraints.
- Automatic OpenAPI 3.1 document generation and Scalar-based documentation UI.
- Request ID propagation, tracing layer, graceful shutdown, and an in-memory
  test client.
- `examples/hello` and `examples/todo` with end-to-end tests.
- Project governance and security documents, ADRs, threat model, and CI.
