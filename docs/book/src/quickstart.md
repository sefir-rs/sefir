# Quick start

Install the CLI:

```bash
cargo install sefir-cli
```

The binary is named `sefir`. To build it from a checkout instead, run
`cargo install --path crates/sefir-cli`.

Create and run a project:

```bash
sefir new my-api --template rest
cd my-api
cargo run
```

Templates:

| Template | Includes |
|---|---|
| `minimal` | One validated endpoint, OpenAPI + docs |
| `rest` | In-memory CRUD, validation, tests, OpenAPI + docs |
| `production` | PostgreSQL via `sefir-data`, session auth + CSRF, security hardening, metrics/health, Redis rate limiter option, Dockerfile + Compose |

Open <http://127.0.0.1:3000/docs> for the generated API reference. Route
metadata is also available to AI coding assistants through the optional MCP
endpoint (`mcp` feature, `examples/secure-api` mounts it at `/mcp`).
