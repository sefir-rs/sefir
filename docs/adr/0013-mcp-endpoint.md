# ADR-0013: Read-only MCP endpoint for AI coding assistants

- **Status:** Accepted
- **Date:** 2026-12-16
- **Deciders:** Sefir maintainers

## Context

Developers increasingly build and modify Sefir applications with AI coding
assistants. Those assistants need accurate, current information about a running
app: registered routes, extractor/validation metadata, request and response
schemas, the generated OpenAPI document, and framework conventions. Copying
that context by hand drifts from the code and encourages guessing. The Model
Context Protocol (MCP) provides a standard tool/resource interface that clients
can connect to over Streamable HTTP. The framework needs a built-in, opt-in
endpoint that gives assistants read-only metadata without executing handlers,
mutating state, or exposing secrets.

## Decision

- Add an optional `sefir` feature `mcp` (`mcp = ["openapi"]`) and a
  `McpConfig` builder. `App::mcp(config)` mounts a Streamable HTTP JSON-RPC 2.0
  endpoint (default path `/mcp`) on the application router using extension
  state; route metadata (`RouteSpec`) and the generated OpenAPI document are
  snapshotted when the router is finalized.
- The endpoint speaks JSON-RPC 2.0 over `POST` with `application/json`
  responses (no server-initiated SSE stream; `GET` returns the framework's 405
  Problem Details). Notifications (requests without `id`, such as
  `notifications/initialized`) receive `202 Accepted` with an empty body.
  Responses include `Cache-Control: no-store`. Protocol errors use standard
  JSON-RPC codes (`-32700` parse error with HTTP 400, `-32600` invalid request,
  `-32601` method not found, `-32602` invalid params, `-32002` resource not
  found). Supported protocol versions are negotiated from the `initialize`
  request (`2025-06-18`, `2025-03-26`, `2024-11-05`; unknown requests fall back
  to `2025-06-18`).
- MCP methods: `initialize`, `ping`, `tools/list`, `tools/call`,
  `resources/list`, `resources/read`, `prompts/list`, `prompts/get`.
- Tools (all read-only):
  - `list_routes` — summary metadata for registered routes; hidden routes are
    excluded unless `include_hidden=true`; optional `tag` and `method` filters.
  - `get_route` — full metadata for one `(method, path)`: parameters, request
    body schema, response schema, body limit, security requirements, tags,
    hidden flag.
  - `get_openapi` — generated OpenAPI 3.1 document (from configured
    title/version/description, or defaults when `.openapi(...)` was not set).
  - `framework_info` — Sefir version, enabled compile-time features, MCP
    endpoint details, registered route count, conventions, and security notes.
- Resources: `sefir://routes` (full route metadata including hidden),
  `sefir://openapi` (OpenAPI JSON), and `sefir://framework` (Markdown guide for
  adding validated routes). Prompts: `sefir_route_guide` with an optional
  `task` argument returning a route implementation checklist.
- Optional static auth: `McpConfig::bearer_token(token)` stores the token in
  `Secret` (redacted Debug, zeroized on drop) and requires
  `Authorization: Bearer <token>` on every POST (including notifications),
  compared in constant time. Missing, malformed, or wrong credentials return
  `401` Problem Details with `WWW-Authenticate: Bearer` and `no-store`.
- Security posture: the endpoint never executes handlers, reads application
  state, or includes secrets/tokens. It exposes route and schema metadata much
  like OpenAPI, but `include_hidden`/the routes resource reveal hidden routes,
  so it is meant for local development or internally protected deployments.
  `App::validate_production()` reports an issue when `.mcp(...)` is enabled
  unless `McpConfig::allow_in_production(true)` is set explicitly (the
  expectation is edge authentication, network policy, or a separate internal
  listener). Existing security middleware (body limits, URI/header limits,
  timeout, host allowlist, rate limit, headers) applies to `/mcp`.
- `examples/secure-api` enables the `mcp` feature and mounts the endpoint with
  `McpConfig::new().server_name("Sefir Secure API Example")`, so AI tools can
  query `http://127.0.0.1:3000/mcp` while developing against the demo API.

## Consequences

- The facade gains no new runtime dependency; the feature reuses `axum`,
  `serde_json`, `seifir-core::RouteSpec`, and `sefir-openapi::build_document`.
- Integration tests cover initialize/version negotiation, notifications,
  tools/list, all four tools, route filtering, hidden routes, OpenAPI output,
  resources, prompts, invalid JSON/batches/methods/tools/resources/prompts,
  GET 405, custom paths, custom instructions, and production preflight.
- The endpoint is read-only metadata; it does not compile code, run tests, or
  call handlers. It exposes no admin mutation tools. Clients must still follow
  the application's auth/RBAC rules when making normal HTTP calls.
- The only built-in auth is the optional shared static bearer token; there is
  no per-user/RBAC integration or token rotation built in yet. Production use
  still requires explicit opt-in plus external protection or the bearer token
  over TLS, and tests cover missing/malformed/wrong/valid tokens. Future work:
  Sefir auth-extractor integration and client compatibility matrix. The route/OpenAPI snapshot is taken at router
  finalization; dynamic route changes are not a Sefir feature.
