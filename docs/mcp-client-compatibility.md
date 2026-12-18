# MCP client compatibility matrix

Sefir's `/mcp` endpoint implements the Streamable HTTP transport subset needed
by read-only metadata clients: JSON-RPC 2.0 over `POST`, JSON responses with
`Cache-Control: no-store`, `202` for notifications, and no server-initiated SSE
stream (`GET /mcp` returns `405`).

## Verified in CI (deterministic HTTP conformance)

`crates/sefir/tests/mcp.rs` exercises the same request sequence MCP clients
use: `initialize` with `Accept: application/json, text/event-stream`, the
`notifications/initialized` notification, `tools/list`, and `tools/call` with
`MCP-Protocol-Version` on later requests. `crates/sefir/tests/mcp_auth.rs`
covers bearer API keys, cookie sessions with `X-CSRF-Token`, per-tool/resource
permissions, hidden-route denial, and audit output. `fuzz/fuzz_targets/mcp_json.rs`
fuzzes arbitrary request bodies through the endpoint.

| Capability | Status | Evidence |
|---|---|---|
| Protocol versions `2025-06-18`, `2025-03-26`, `2024-11-05` | Supported | `initialize` negotiation tests; unknown versions fall back to `2025-06-18` |
| JSON response + `Cache-Control: no-store` | Supported | `mcp_streamable_http_handshake_matches_client_flows` |
| Notifications (`202`, empty body) | Supported | Handshake and optional-bearer tests |
| Tools/resources/prompts | Supported | `mcp.rs` full-surface test |
| Static HTTP client config (`type: "http", url: ...`) | Supported | `examples/secure-api/.mcp.json`, handshake test |
| Bearer token via `Authorization` header | Supported | `McpConfig::bearer_token` tests |
| API-key/JWT/session auth + per-tool RBAC | Supported | `McpRbacAuthorizer` tests and permission table in `crates/sefir/src/mcp_auth.rs` |
| Hidden route metadata | Denied by default | `allow_hidden_routes(false)` + `mcp:routes:hidden` permission tests |
| Server-initiated SSE / `GET` stream | Not offered | `GET /mcp` returns `405` Problem Details and is tested |
| Batch JSON-RPC | Rejected | batch test returns `-32600` |
| Interactive desktop/GUI MCP clients | Not executed in CI | Requires third-party client runtimes/credentials; run your client against `/mcp` and report issues |

## Per-client notes

- **HTTP clients configured with a URL** (Claude-style HTTP MCP entries,
  Cursor, VS Code-style MCP configs, or a custom fetch client): use
  `{"type":"http","url":"http://127.0.0.1:3000/mcp"}`. Add an `Authorization:
  Bearer ...` header when `McpConfig::bearer_token` or an API-key-backed
  `McpRbacAuthorizer` is enabled. Cookie-auth MCP calls must also send the
  session's `X-CSRF-Token`.
- **Clients that expect SSE first**: Sefir returns a normal JSON response even
  when the client advertises `Accept: application/json, text/event-stream`;
  clients that require an `text/event-stream` response are not compatible.
- **stdio-only launchers**: point them at the optional `rust-mcp-server` entry
  for local cargo tools, or use a thin stdio-to-HTTP bridge for `/mcp`.

Recorded live-client matrix runs belong in release evidence; CI currently
proves protocol behavior at the HTTP layer and leaves desktop GUI automation as
an external/manual gate.
