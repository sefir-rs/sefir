//! Read-only Model Context Protocol (MCP) endpoint for AI coding assistants.
//!
//! Enable the `mcp` feature and call [`crate::App::mcp`] to mount a Streamable
//! HTTP endpoint (JSON-RPC 2.0 over `POST`) that exposes this application's
//! registered route metadata, OpenAPI document, and Sefir conventions as MCP
//! tools/resources/prompts. It never executes route handlers, never touches
//! application state, and contains no secrets.
//!
//! The endpoint is a development/assistant aid. [`crate::App::validate_production`]
//! flags it unless [`McpConfig::allow_in_production`] is explicitly enabled
//! for a protected deployment.

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use axum::Extension;
use axum::Router;
use axum::body::Bytes;
use axum::extract::FromRequest;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use sefir_core::{ApiError, ConfigError, RouteSpec, Secret, SefirState};
use serde_json::{Map, Value, json};
use subtle::ConstantTimeEq;

const SUPPORTED_PROTOCOL_VERSIONS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];
const DEFAULT_PROTOCOL_VERSION: &str = "2025-06-18";

const DEFAULT_INSTRUCTIONS: &str = "Sefir is a secure-by-default, FastAPI-style Rust web API framework. Use list_routes, get_route, and get_openapi to inspect this running application before editing code. Conventions: register routes explicitly with routes![...]; derive Schema and Validate on DTOs so runtime validation and OpenAPI stay in sync; prefer Validated<Json<T>> for request bodies, Query<T>/Path<T> for inputs, and ApiResult<T> with ApiError Problem Details; never log or return secrets or tokens. This endpoint is read-only metadata and does not execute handlers.";

const FRAMEWORK_GUIDE: &str = r#"# Sefir framework guide for AI coding assistants

Sefir is a secure-by-default, FastAPI-style web API framework for Rust
(Tokio + Hyper + Axum/Tower hidden behind a small facade).

## Core conventions
- Routes use attribute macros (`#[get("/todos/{id}", tag = "todos", summary = "...")]`)
  and are registered explicitly with `routes![handler_a, handler_b]`.
- DTOs derive `Schema` and `Validate`; the same `#[validate(...)]` rules feed
  runtime validation and OpenAPI 3.1 generation.
- Extractors: `Json<T>`, `Validated<Json<T>>`, `Query<T>`, `Path<T>`, `State<T>`,
  `AuthUser`, `OptionalAuthUser`.
- Handlers return `ApiResult<T>` or `Result<T, ApiError>`; errors use RFC 9457
  Problem Details (`application/problem+json`).
- Register state with `.state(...)`, OpenAPI with `.openapi(title, version)`,
  docs with `.docs("/docs")`, auth with `.auth(service)`.

## Workflow for changes
1. Call `list_routes` / `get_route` to see existing patterns, tags, auth, and
   validation rules. Hidden routes are excluded unless `include_hidden` is set.
2. Call `get_openapi` (or read resource `sefir://openapi`) before changing
   public request/response shapes.
3. Keep input and output DTOs separate; use `#[serde(deny_unknown_fields)]` and
   matching validation rules. Never put secrets in logs, errors, or schemas.
4. Run tests and verify `/mcp` still reports the updated metadata.
"#;

/// Parsed MCP operation presented to an [`McpAuthorizer`].
///
/// Fields are borrowed from the validated JSON-RPC request and never contain
/// arbitrary request bodies beyond the tool, resource, or prompt name selected
/// by the caller. Custom authorizers can ignore fields they do not use; the
/// built-in RBAC authorizer maps them to permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpOperation<'a> {
    /// JSON-RPC method (`initialize`, `tools/call`, `resources/read`, ...).
    pub method: &'a str,
    /// Tool name for `tools/call`, when it is a string.
    pub tool: Option<&'a str>,
    /// Resource URI for `resources/read`, when it is a string.
    pub resource: Option<&'a str>,
    /// Prompt name for `prompts/get`, when it is a string.
    pub prompt: Option<&'a str>,
    /// True when the request asks for hidden route metadata (and the endpoint
    /// permits revealing it). Authorizers should require an extra permission.
    pub include_hidden: bool,
    /// True for JSON-RPC notifications (requests without an `id`).
    pub notification: bool,
}

impl McpOperation<'_> {
    /// Returns a short, secret-free target label for audit events.
    #[must_use]
    pub fn target(&self) -> String {
        if let Some(tool) = self.tool {
            format!("tool:{tool}")
        } else if let Some(resource) = self.resource {
            format!("resource:{resource}")
        } else if let Some(prompt) = self.prompt {
            format!("prompt:{prompt}")
        } else {
            format!("method:{}", self.method)
        }
    }
}

/// Request-level authorization hook for the MCP endpoint.
///
/// Implement this to enforce application identity/RBAC policy (for example by
/// verifying a session, JWT, or API key from request headers with an
/// application-owned async lookup, or by delegating to
/// [`crate::McpRbacAuthorizer`] when the `auth` feature is enabled). Return
/// `Ok(())` to allow the request or an [`ApiError`] (for example `401`/`403`)
/// to reject it. The hook runs after the optional static bearer token check,
/// after JSON-RPC envelope parsing, and before dispatch; malformed JSON-RPC
/// never reaches an application handler.
#[async_trait]
pub trait McpAuthorizer: Send + Sync {
    /// Authorizes one parsed MCP request from its HTTP headers and operation.
    async fn authorize(
        &self,
        headers: &HeaderMap,
        operation: &McpOperation<'_>,
    ) -> Result<(), ApiError>;
}

/// Configuration for the read-only MCP endpoint.
///
/// Defaults: path `/mcp`, server name `sefir`, server version from the facade
/// crate, built-in Sefir instructions, `allow_in_production = false`, and no
/// authorizer/token.
#[derive(Clone)]
pub struct McpConfig {
    /// HTTP path for the MCP endpoint. Must start with `/` and contain more
    /// than one character.
    pub path: String,
    /// MCP `serverInfo.name` advertised during `initialize`.
    pub server_name: String,
    /// MCP `serverInfo.version` advertised during `initialize`.
    pub server_version: String,
    /// Optional custom instructions replacing the built-in Sefir guidance.
    pub instructions: Option<String>,
    /// Set `true` to silence the production preflight warning when the
    /// endpoint is intentionally exposed behind your own access control.
    pub allow_in_production: bool,
    /// Set `true` to allow exposing routes marked `hidden` through
    /// `list_routes(include_hidden=true)`, `get_route`, and the
    /// `sefir://routes` resource. Defaults to `false` (hidden routes are
    /// omitted and look absent).
    pub allow_hidden_routes: bool,
    /// Optional static bearer token required on every `/mcp` request via
    /// `Authorization: Bearer <token>`. Stored in [`Secret`] so `Debug`
    /// redacts it and it is zeroized on drop; missing/wrong credentials yield
    /// `401 unauthorised` Problem Details with `WWW-Authenticate: Bearer`.
    /// For AIs/tools, pass it through their MCP server headers config.
    pub bearer_token: Option<Secret<String>>,
    authorizer: Option<Arc<dyn McpAuthorizer>>,
}

impl fmt::Debug for McpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpConfig")
            .field("path", &self.path)
            .field("server_name", &self.server_name)
            .field("server_version", &self.server_version)
            .field("instructions", &self.instructions)
            .field("allow_in_production", &self.allow_in_production)
            .field("allow_hidden_routes", &self.allow_hidden_routes)
            .field("bearer_token", &self.bearer_token)
            .field("authorizer", &self.authorizer.is_some())
            .finish()
    }
}

impl Default for McpConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl McpConfig {
    /// Creates a configuration with the default path `/mcp`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            path: "/mcp".to_owned(),
            server_name: "sefir".to_owned(),
            server_version: env!("CARGO_PKG_VERSION").to_owned(),
            instructions: None,
            allow_in_production: false,
            allow_hidden_routes: false,
            bearer_token: None,
            authorizer: None,
        }
    }

    /// Sets a request-level authorization hook (for example session/JWT/API-key
    /// or per-tool RBAC checks) for every MCP request.
    #[must_use]
    pub fn authorizer<A>(mut self, authorizer: A) -> Self
    where
        A: McpAuthorizer + 'static,
    {
        self.authorizer = Some(Arc::new(authorizer));
        self
    }

    /// Requires `Authorization: Bearer <token>` on every MCP request.
    ///
    /// # Panics
    ///
    /// Panics if `token` is empty or contains whitespace.
    #[must_use]
    pub fn bearer_token(self, token: impl Into<String>) -> Self {
        self.try_bearer_token(token)
            .unwrap_or_else(|error| panic!("{error}"))
    }

    /// Fallible variant of [`McpConfig::bearer_token`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `token` is empty or contains whitespace.
    pub fn try_bearer_token(mut self, token: impl Into<String>) -> Result<Self, ConfigError> {
        let token = token.into();
        if token.is_empty() || token.chars().any(char::is_whitespace) {
            return Err(ConfigError::new(
                "MCP bearer token must be non-empty and contain no whitespace",
            ));
        }
        self.bearer_token = Some(Secret::new(token));
        Ok(self)
    }

    /// Sets the endpoint path.
    ///
    /// # Panics
    ///
    /// Panics if `path` is empty, `/`, or does not start with `/`.
    #[must_use]
    pub fn path(self, path: impl Into<String>) -> Self {
        self.try_path(path)
            .unwrap_or_else(|error| panic!("{error}"))
    }

    /// Fallible variant of [`McpConfig::path`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `path` is empty, `/`, or does not start with
    /// `/`.
    pub fn try_path(mut self, path: impl Into<String>) -> Result<Self, ConfigError> {
        let path = path.into();
        if !path.starts_with('/') || path.len() <= 1 {
            return Err(ConfigError::new(
                "MCP path must start with `/` and contain a segment",
            ));
        }
        self.path = path;
        Ok(self)
    }

    /// Sets the advertised MCP server name.
    #[must_use]
    pub fn server_name(mut self, name: impl Into<String>) -> Self {
        self.server_name = name.into();
        self
    }

    /// Sets the advertised MCP server version.
    #[must_use]
    pub fn server_version(mut self, version: impl Into<String>) -> Self {
        self.server_version = version.into();
        self
    }

    /// Replaces the built-in instructions returned by `initialize`.
    #[must_use]
    pub fn instructions(mut self, instructions: impl Into<String>) -> Self {
        self.instructions = Some(instructions.into());
        self
    }

    /// Allows the endpoint to pass the production preflight check.
    ///
    /// Only use this when the endpoint is protected by your own deployment
    /// controls (edge auth, network policy, separate internal listener).
    #[must_use]
    pub fn allow_in_production(mut self, allow: bool) -> Self {
        self.allow_in_production = allow;
        self
    }

    /// Allows or suppresses hidden route metadata at the MCP endpoint.
    ///
    /// Hidden routes (`#[get("/internal", hidden)]`) are omitted from
    /// `list_routes`, look absent to `get_route`, and are filtered out of the
    /// `sefir://routes` resource unless this is `true`. Even when enabled,
    /// configure [`crate::McpRbacAuthorizer`] with a distinct
    /// `mcp:routes:hidden` permission so only privileged principals can see
    /// them.
    #[must_use]
    pub fn allow_hidden_routes(mut self, allow: bool) -> Self {
        self.allow_hidden_routes = allow;
        self
    }

    fn effective_instructions(&self) -> String {
        self.instructions
            .clone()
            .unwrap_or_else(|| DEFAULT_INSTRUCTIONS.to_owned())
    }
}

struct McpContext {
    config: McpConfig,
    routes: Vec<RouteSpec>,
    openapi: Value,
}

pub(crate) fn attach(
    router: Router<SefirState>,
    config: McpConfig,
    routes: Vec<RouteSpec>,
    openapi: Value,
) -> Router<SefirState> {
    let path = config.path.clone();
    let context = Arc::new(McpContext {
        config,
        routes,
        openapi,
    });
    let mcp_router: Router<SefirState> = Router::new()
        .route(&path, post(mcp_post))
        .layer(Extension(context));
    router.merge(mcp_router)
}

fn mcp_authorized(context: &McpContext, headers: &HeaderMap) -> bool {
    let Some(expected) = &context.config.bearer_token else {
        return true;
    };
    let Some(value) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let Some((scheme, presented)) = value.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer")
        || presented.is_empty()
        || presented.chars().any(char::is_whitespace)
    {
        return false;
    }
    bool::from(
        expected
            .expose_secret()
            .as_bytes()
            .ct_eq(presented.as_bytes()),
    )
}

fn mcp_unauthorized_response() -> Response {
    let mut response = ApiError::new(
        StatusCode::UNAUTHORIZED,
        "unauthorized",
        "A valid MCP bearer token is required.",
    )
    .into_response();
    let response_headers = response.headers_mut();
    response_headers.insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    response_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

struct McpBody(Bytes);

impl<S> FromRequest<S> for McpBody
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(
        request: axum::extract::Request,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        match Bytes::from_request(request, state).await {
            Ok(bytes) => Ok(Self(bytes)),
            Err(rejection) => {
                let status = rejection.status();
                if status == StatusCode::PAYLOAD_TOO_LARGE {
                    Err(ApiError::new(
                        status,
                        "payload_too_large",
                        "The request body is too large.",
                    ))
                } else {
                    tracing::debug!(%rejection, "MCP request body could not be read");
                    Err(ApiError::bad_request("The request body could not be read."))
                }
            }
        }
    }
}

async fn mcp_post(
    Extension(context): Extension<Arc<McpContext>>,
    headers: HeaderMap,
    McpBody(body): McpBody,
) -> Response {
    if !mcp_authorized(&context, &headers) {
        return mcp_unauthorized_response();
    }
    let request: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return rpc_error_response(StatusCode::BAD_REQUEST, Value::Null, -32700, "Parse error");
        }
    };
    let Some(object) = request.as_object() else {
        return rpc_error_response(
            StatusCode::OK,
            Value::Null,
            -32600,
            "Invalid Request: expected a JSON-RPC object (batch requests are not supported)",
        );
    };
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return rpc_error_response(
            StatusCode::OK,
            object.get("id").cloned().unwrap_or(Value::Null),
            -32600,
            "Invalid Request: jsonrpc must be \"2.0\"",
        );
    }
    let Some(method) = object.get("method").and_then(Value::as_str) else {
        return rpc_error_response(
            StatusCode::OK,
            object.get("id").cloned().unwrap_or(Value::Null),
            -32600,
            "Invalid Request: method must be a string",
        );
    };
    let params = object.get("params").cloned().unwrap_or(Value::Null);
    let notification = !object.contains_key("id");
    let operation = mcp_operation(method, &params, &context.config, notification);
    if let Some(authorizer) = &context.config.authorizer
        && let Err(error) = authorizer.authorize(&headers, &operation).await
    {
        let mut response = error.into_response();
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return response;
    }
    // A missing `id` marks a JSON-RPC notification (for example
    // `notifications/initialized`); MCP Streamable HTTP expects 202 Accepted.
    let Some(id) = object.get("id").cloned() else {
        return json_response(StatusCode::ACCEPTED, Value::Null, true);
    };
    if !matches!(id, Value::String(_) | Value::Number(_) | Value::Null) {
        return rpc_error_response(
            StatusCode::OK,
            Value::Null,
            -32600,
            "Invalid Request: id must be a string, number, or null",
        );
    }
    match dispatch(&context, method, &params) {
        Ok(result) => rpc_result_response(id, result),
        Err(error) => rpc_error_response(StatusCode::OK, id, error.code, &error.message),
    }
}

fn mcp_operation<'a>(
    method: &'a str,
    params: &'a Value,
    config: &McpConfig,
    notification: bool,
) -> McpOperation<'a> {
    let tool = (method == "tools/call")
        .then(|| params.get("name").and_then(Value::as_str))
        .flatten();
    let resource = (method == "resources/read")
        .then(|| params.get("uri").and_then(Value::as_str))
        .flatten();
    let prompt = (method == "prompts/get")
        .then(|| params.get("name").and_then(Value::as_str))
        .flatten();
    let include_hidden = config.allow_hidden_routes
        && (tool == Some("list_routes")
            && params
                .get("arguments")
                .and_then(|arguments| arguments.get("include_hidden"))
                .and_then(Value::as_bool)
                .unwrap_or(false)
            || resource == Some("sefir://routes"));
    McpOperation {
        method,
        tool,
        resource,
        prompt,
        include_hidden,
        notification,
    }
}

struct RpcError {
    code: i32,
    message: String,
}

impl RpcError {
    fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

fn dispatch(context: &McpContext, method: &str, params: &Value) -> Result<Value, RpcError> {
    match method {
        "initialize" => Ok(initialize_result(context, params)),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tool_definitions() })),
        "tools/call" => call_tool(context, params),
        "resources/list" => Ok(json!({ "resources": resource_definitions() })),
        "resources/read" => read_resource(context, params),
        "prompts/list" => Ok(json!({ "prompts": prompt_definitions() })),
        "prompts/get" => get_prompt(params),
        other => Err(RpcError::new(-32601, format!("Method not found: {other}"))),
    }
}

fn initialize_result(context: &McpContext, params: &Value) -> Value {
    let requested = params.get("protocolVersion").and_then(Value::as_str);
    let protocol_version = requested
        .filter(|version| SUPPORTED_PROTOCOL_VERSIONS.contains(version))
        .unwrap_or(DEFAULT_PROTOCOL_VERSION);
    json!({
        "protocolVersion": protocol_version,
        "capabilities": {
            "tools": { "listChanged": false },
            "resources": { "subscribe": false, "listChanged": false },
            "prompts": { "listChanged": false }
        },
        "serverInfo": {
            "name": context.config.server_name,
            "version": context.config.server_version
        },
        "instructions": context.config.effective_instructions()
    })
}

fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "list_routes",
            "description": "List registered Sefir HTTP routes with method, path, summary, operationId, tags, and security metadata. Hidden routes are omitted by default.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "include_hidden": { "type": "boolean", "description": "Include routes marked hidden from OpenAPI." },
                    "tag": { "type": "string", "description": "Only routes with this exact tag (case-insensitive)." },
                    "method": { "type": "string", "description": "Only routes with this HTTP method (for example GET or POST)." }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "get_route",
            "description": "Get full metadata for one route: parameters, request body schema, response schema, body limit, security requirements, and handler operationId.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "method": { "type": "string", "description": "HTTP method, for example POST." },
                    "path": { "type": "string", "description": "Exact route path, for example /todos/{id}." }
                },
                "required": ["method", "path"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "get_openapi",
            "description": "Return the generated OpenAPI 3.1 document for this application as JSON.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "framework_info",
            "description": "Return Sefir version, enabled compile-time features, MCP endpoint details, and coding conventions for this app.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
    ]
}

fn call_tool(context: &McpContext, params: &Value) -> Result<Value, RpcError> {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return Err(RpcError::new(
            -32602,
            "Invalid params: tools/call requires a string `name`",
        ));
    };
    let arguments = match params.get("arguments") {
        Some(value) if !value.is_object() && !value.is_null() => {
            return Err(RpcError::new(
                -32602,
                "Invalid params: `arguments` must be an object",
            ));
        }
        Some(value) => value,
        None => &Value::Null,
    };
    match name {
        "list_routes" => Ok(list_routes_tool(context, arguments)),
        "get_route" => Ok(get_route_tool(context, arguments)),
        "get_openapi" => Ok(tool_success(
            serde_json::to_string_pretty(&context.openapi).unwrap_or_else(|_| "{}".to_owned()),
            Some(context.openapi.clone()),
        )),
        "framework_info" => Ok(tool_success(
            serde_json::to_string_pretty(&framework_info(context))
                .unwrap_or_else(|_| "{}".to_owned()),
            Some(framework_info(context)),
        )),
        other => Err(RpcError::new(-32602, format!("Unknown tool: {other}"))),
    }
}

fn list_routes_tool(context: &McpContext, arguments: &Value) -> Value {
    let include_hidden = arguments
        .get("include_hidden")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if include_hidden && !context.config.allow_hidden_routes {
        return tool_error("Hidden route metadata is disabled by server policy.");
    }
    let tag = arguments
        .get("tag")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let method = arguments
        .get("method")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let mut routes: Vec<Value> = context
        .routes
        .iter()
        .filter(|spec| include_hidden || !spec.hidden)
        .filter(|spec| {
            tag.is_none_or(|tag| spec.tags.iter().any(|item| item.eq_ignore_ascii_case(tag)))
        })
        .filter(|spec| {
            method.is_none_or(|method| spec.method.as_str().eq_ignore_ascii_case(method))
        })
        .map(route_summary)
        .collect();
    routes.sort_by(|left, right| {
        let left_key = (
            left["path"].as_str().unwrap_or_default().to_owned(),
            left["method"].as_str().unwrap_or_default().to_owned(),
        );
        let right_key = (
            right["path"].as_str().unwrap_or_default().to_owned(),
            right["method"].as_str().unwrap_or_default().to_owned(),
        );
        left_key.cmp(&right_key)
    });
    let result = json!({ "count": routes.len(), "routes": routes });
    tool_success(
        serde_json::to_string_pretty(&result).unwrap_or_else(|_| "{}".to_owned()),
        Some(result),
    )
}

fn get_route_tool(context: &McpContext, arguments: &Value) -> Value {
    let method = arguments
        .get("method")
        .and_then(Value::as_str)
        .map(str::trim);
    let path = arguments.get("path").and_then(Value::as_str).map(str::trim);
    let (Some(method), Some(path)) = (method, path) else {
        return tool_error("get_route requires string `method` and `path` arguments.");
    };
    let Some(spec) = context.routes.iter().find(|spec| {
        spec.method.as_str().eq_ignore_ascii_case(method)
            && spec.path == path
            && (context.config.allow_hidden_routes || !spec.hidden)
    }) else {
        return tool_error(format!(
            "Route {method} {path} was not found. Call list_routes to see registered routes."
        ));
    };
    let result = route_detail(spec);
    tool_success(
        serde_json::to_string_pretty(&result).unwrap_or_else(|_| "{}".to_owned()),
        Some(result),
    )
}

fn framework_info(context: &McpContext) -> Value {
    let mut features: Vec<&str> = vec!["openapi", "mcp"];
    if cfg!(feature = "docs") {
        features.push("docs");
    }
    if cfg!(feature = "auth") {
        features.push("auth");
    }
    if cfg!(feature = "client") {
        features.push("client");
    }
    if cfg!(feature = "oidc") {
        features.push("oidc");
    }
    json!({
        "name": "sefir",
        "version": env!("CARGO_PKG_VERSION"),
        "mcp": {
            "endpoint": context.config.path,
            "protocolVersions": SUPPORTED_PROTOCOL_VERSIONS,
            "readOnly": true,
            "allowHiddenRoutes": context.config.allow_hidden_routes
        },
        "features": features,
        "registeredRoutes": context.routes.len(),
        "tools": ["list_routes", "get_route", "get_openapi", "framework_info"],
        "conventions": [
            "Register routes explicitly with routes![...] and attribute macros.",
            "Derive Schema and Validate on DTOs so validation and OpenAPI share one source.",
            "Use Validated<Json<T>>, Query<T>, Path<T>, State<T>, AuthUser extractors.",
            "Return ApiResult<T> / ApiError Problem Details; hide internal error details.",
            "Never log or serialize secrets, tokens, cookies, or API keys."
        ],
        "securityNotes": [
            "This MCP endpoint exposes read-only route/OpenAPI metadata and never executes handlers, so handlers must still enforce authorization themselves.",
            "Hidden route metadata is denied unless McpConfig::allow_hidden_routes(true) is set; even then use McpRbacAuthorizer so only privileged principals hold mcp:routes:hidden.",
            "The production preflight flags `.mcp(...)` unless McpConfig::allow_in_production(true) is set behind your own access control."
        ],
        "guideResource": "sefir://framework"
    })
}

fn route_summary(spec: &RouteSpec) -> Value {
    json!({
        "method": spec.method.as_str(),
        "path": spec.path,
        "status": spec.status,
        "operationId": spec.operation_id,
        "tags": spec.tags,
        "summary": spec.summary,
        "security": security_json(spec),
        "hidden": spec.hidden
    })
}

fn route_detail(spec: &RouteSpec) -> Value {
    json!({
        "method": spec.method.as_str(),
        "path": spec.path,
        "status": spec.status,
        "operationId": spec.operation_id,
        "tags": spec.tags,
        "summary": spec.summary,
        "description": spec.description,
        "hidden": spec.hidden,
        "bodyLimit": spec.body_limit,
        "security": security_json(spec),
        "parameters": spec.params.iter().map(|param| json!({
            "name": param.name,
            "in": param.location.as_str(),
            "required": param.required,
            "description": param.description,
            "schema": param.schema
        })).collect::<Vec<_>>(),
        "requestBody": spec.request_body.as_ref().map(|body| json!({
            "required": body.required,
            "schema": body.schema
        })),
        "response": spec.response.as_ref().map(|response| json!({
            "status": response.status,
            "description": response.description,
            "schema": response.schema
        }))
    })
}

fn security_json(spec: &RouteSpec) -> Vec<Value> {
    spec.security
        .iter()
        .map(|(scheme, scopes)| json!({ "scheme": scheme, "scopes": scopes }))
        .collect()
}

fn resource_definitions() -> Vec<Value> {
    vec![
        json!({
            "uri": "sefir://routes",
            "name": "Registered routes",
            "description": "All registered routes with full metadata (including hidden flag).",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "sefir://openapi",
            "name": "OpenAPI 3.1 document",
            "description": "Generated OpenAPI document for this application.",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "sefir://framework",
            "name": "Sefir framework guide",
            "description": "Quick conventions and workflow guidance for AI coding assistants.",
            "mimeType": "text/markdown"
        }),
    ]
}

fn read_resource(context: &McpContext, params: &Value) -> Result<Value, RpcError> {
    let Some(uri) = params.get("uri").and_then(Value::as_str) else {
        return Err(RpcError::new(
            -32602,
            "Invalid params: resources/read requires a string `uri`",
        ));
    };
    let (mime_type, text) = match uri {
        "sefir://routes" => {
            let routes: Vec<Value> = context
                .routes
                .iter()
                .filter(|spec| context.config.allow_hidden_routes || !spec.hidden)
                .map(route_detail)
                .collect();
            (
                "application/json",
                serde_json::to_string_pretty(&routes).unwrap_or_else(|_| "[]".to_owned()),
            )
        }
        "sefir://openapi" => (
            "application/json",
            serde_json::to_string_pretty(&context.openapi).unwrap_or_else(|_| "{}".to_owned()),
        ),
        "sefir://framework" => ("text/markdown", FRAMEWORK_GUIDE.to_owned()),
        other => {
            return Err(RpcError::new(
                -32002,
                format!("Resource not found: {other}"),
            ));
        }
    };
    Ok(json!({
        "contents": [{ "uri": uri, "mimeType": mime_type, "text": text }]
    }))
}

fn prompt_definitions() -> Vec<Value> {
    vec![json!({
        "name": "sefir_route_guide",
        "description": "Guidance for adding a validated Sefir route with shared OpenAPI metadata.",
        "arguments": [{
            "name": "task",
            "description": "Optional description of the route or change.",
            "required": false
        }]
    })]
}

fn get_prompt(params: &Value) -> Result<Value, RpcError> {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return Err(RpcError::new(
            -32602,
            "Invalid params: prompts/get requires a string `name`",
        ));
    };
    if name != "sefir_route_guide" {
        return Err(RpcError::new(-32602, format!("Unknown prompt: {name}")));
    }
    let task = params
        .get("arguments")
        .and_then(|arguments| arguments.get("task"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let mut text = String::from(
        "Follow Sefir conventions for this change: define request/response DTOs with `#[derive(Serialize, Deserialize, Schema, Validate)]`, keep separate input/output types, register the handler in `routes![...]`, return `ApiResult<T>` with `ApiError` Problem Details, and add tests. Check existing routes with `list_routes` and `get_route` first.",
    );
    if let Some(task) = task {
        text.push_str("\n\nTask: ");
        text.push_str(task);
    }
    Ok(json!({
        "description": "Sefir route implementation checklist",
        "messages": [{
            "role": "user",
            "content": { "type": "text", "text": text }
        }]
    }))
}

fn tool_success(text: String, structured: Option<Value>) -> Value {
    let mut result = Map::new();
    result.insert(
        "content".to_owned(),
        json!([{ "type": "text", "text": text }]),
    );
    result.insert("isError".to_owned(), json!(false));
    if let Some(structured) = structured {
        result.insert("structuredContent".to_owned(), structured);
    }
    Value::Object(result)
}

fn tool_error(message: impl Into<String>) -> Value {
    json!({
        "content": [{ "type": "text", "text": message.into() }],
        "isError": true
    })
}

fn rpc_result_response(id: Value, result: Value) -> Response {
    json_response(
        StatusCode::OK,
        json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        false,
    )
}

fn rpc_error_response(status: StatusCode, id: Value, code: i32, message: &str) -> Response {
    json_response(
        status,
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": message }
        }),
        false,
    )
}

fn json_response(status: StatusCode, body: Value, empty_body: bool) -> Response {
    let mut response = if empty_body {
        status.into_response()
    } else {
        let mut response = (status, axum::Json(body)).into_response();
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        response
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
