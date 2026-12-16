# CLI

`sefir` subcommands:

| Command | Purpose |
|---|---|
| `sefir new <name> [--template minimal\|rest\|production] [--dir <path>] [--sefir-path <path>]` | Scaffold a project |
| `sefir dev [--bin <name>] [-- <args>]` | Run the current project with `cargo run` |
| `sefir routes [--path <dir>] [--json]` | List route attributes in source files |
| `sefir openapi [--url <url>] [-o <file>]` | Fetch and pretty-print `/openapi.json` from a running app |
| `sefir doctor [--path <dir>]` | Check MSRV, dependency, routes, and common config pitfalls |
| `sefir keygen [--bytes 32] [--format hex\|base64]` | Generate random secret material |

New projects default to `sefir = "0.1"`; until the first crates.io release,
pass `--sefir-path crates/sefir` (or the appropriate paths for the feature
crates) to use local sources.
