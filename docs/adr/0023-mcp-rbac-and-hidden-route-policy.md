# ADR-0023: MCP RBAC authorizer, operation-aware hook, and hidden-route policy

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Sefir maintainers

## Context

ADR-0013/0021 added the read-only MCP endpoint, an optional shared static
bearer token, and a request-level `McpAuthorizer` hook. The 2026-12-18 review
found that no built-in adapter tied MCP to application identity/RBAC,
authorizers could not see the requested tool/resource, hidden route metadata
was reachable via `include_hidden`/`sefir://routes`, and large/deep JSON-RPC and
rate-limit behavior lacked dedicated tests/fuzzing.

## Decision

- Change `McpAuthorizer::authorize` to receive
  `(headers, &McpOperation<'_>)` where `McpOperation` exposes the JSON-RPC
  method, tool/resource/prompt name, hidden-metadata request flag, and
  notification flag. The optional static bearer check still runs before JSON
  parsing; custom and built-in authorizers run after envelope parsing and
  before dispatch. This is a pre-1.0 breaking trait change.
- Add `McpRbacAuthorizer` behind `mcp` + `auth` (facade default includes
  `auth`). It authenticates through `AuthService::authenticate_headers`
  (API keys, JWTs, sessions with CSRF) and requires `mcp:access` plus explicit
  per-operation permissions (`mcp:tools:list`, `mcp:tool:<name>`,
  `mcp:resources:list`, `mcp:resource:<uri>`, `mcp:prompts:list`,
  `mcp:prompt:<name>`) satisfied by `Rbac` role grants or matching credential
  scopes. Per-target overrides and a configurable base permission are exposed;
  decisions emit new `AuditAction::McpAccessAllowed` / `McpAccessDenied` events
  with subject, auth method, secret-free target label, and reason.
- Deny hidden route metadata by default: `McpConfig::allow_hidden_routes`
  defaults to `false`. In deny mode `list_routes(include_hidden=true)` returns
  a tool error, `get_route` treats hidden routes as absent, and
  `sefir://routes` filters them out. When enabled, `McpOperation.include_hidden`
  is set so `McpRbacAuthorizer` requires the distinct `mcp:routes:hidden`
  permission.
- Keep the endpoint bounded through existing security middleware: add a
  dedicated body extractor mapping oversized bodies to `413 payload_too_large`
  Problem Details, rely on the parser recursion limit for nesting depth, test
  rate limiting on `/mcp`, add Streamable HTTP handshake conformance tests, and
  add a `mcp_json` fuzz target to the nightly workflow.

## Consequences

- Applications using the default facade features gain a production-usable MCP
  auth adapter without custom code; permission names are documented on
  `McpRbacAuthorizer` and in README/SECURITY.
- Hidden route metadata now requires two explicit opt-ins (server config and
  permission/policy), closing accidental disclosure through `include_hidden`.
- Existing custom `McpAuthorizer` implementations must add the
  `&McpOperation` parameter and may inspect it or ignore it.
- Interactive third-party desktop MCP clients are not automated in CI; the
  HTTP-level conformance flow and a per-client compatibility matrix
  (`docs/mcp-client-compatibility.md`) are provided, and live client runs remain
  release evidence. Static bearer token expiry/rotation is not built in; use
  `McpRbacAuthorizer` API keys (which support expiry/revocation) instead.
