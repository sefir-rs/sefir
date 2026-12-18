//! RBAC, credential, hidden-route, and audit tests for `McpRbacAuthorizer`.
#![cfg(all(feature = "mcp", feature = "auth"))]

use std::sync::Arc;

use sefir::prelude::*;
use sefir::test::{TestClient, TestResponse};
use serde_json::{Value, json};

fn reader_rbac() -> Rbac {
    Rbac::new()
        .grant("reader", MCP_BASE_PERMISSION)
        .grant("reader", "mcp:tools:list")
        .grant("reader", "mcp:tool:list_routes")
        .grant("reader", "mcp:resources:list")
        .grant("reader", "mcp:resource:sefir://routes")
        .grant("reader", "mcp:prompts:list")
        .grant("admin", MCP_BASE_PERMISSION)
        .grant("admin", "mcp:tools:list")
        .grant("admin", "mcp:tool:list_routes")
        .grant("admin", "mcp:tool:get_openapi")
        .grant("admin", "mcp:resources:list")
        .grant("admin", "mcp:resource:sefir://routes")
        .grant("admin", "mcp:resource:sefir://openapi")
        .grant("admin", MCP_HIDDEN_ROUTES_PERMISSION)
}

#[tokio::test]
async fn rbac_authorizer_enforces_authentication_permissions_and_audits() {
    let audit = Arc::new(MemoryAuditSink::new());
    let keys = ApiKeyManager::in_memory();
    let sessions =
        SessionManager::in_memory(SessionConfig::for_local_development()).expect("sessions");
    let reader = keys
        .issue("reader-1", vec!["reader".to_owned()], Vec::new())
        .await
        .expect("reader key");
    let admin = keys
        .issue("admin-1", vec!["admin".to_owned()], Vec::new())
        .await
        .expect("admin key");
    let scoped = keys
        .issue(
            "scope-1",
            Vec::new(),
            vec![MCP_BASE_PERMISSION.to_owned(), "mcp:tools:list".to_owned()],
        )
        .await
        .expect("scoped key");

    let auth = AuthService::new()
        .with_api_keys(keys.clone())
        .with_sessions(sessions.clone())
        .with_audit_sink(audit.clone());
    let client = TestClient::new(
        App::new().auth(auth.clone()).mcp(
            McpConfig::new()
                .allow_hidden_routes(true)
                .authorizer(McpRbacAuthorizer::new(auth, reader_rbac())),
        ),
    );

    // Missing credentials are rejected before dispatch with an audit event.
    let missing = post(&client, None, "ping", json!({})).await;
    assert_problem(&missing, 401, "unauthorized");
    assert_eq!(missing.header("cache-control"), Some("no-store"));

    // Invalid credentials are rejected.
    let invalid = post(&client, Some("sfk_invalid_key"), "ping", json!({})).await;
    assert_problem(&invalid, 401, "unauthorized");

    // reader can list tools and call the explicitly granted list_routes tool.
    let tools = post(&client, Some(&reader.key), "tools/list", json!({})).await;
    assert_eq!(tools.status(), 200, "{}", tools.text());
    let called = post(
        &client,
        Some(&reader.key),
        "tools/call",
        json!({ "name": "list_routes", "arguments": {} }),
    )
    .await;
    assert_eq!(called.status(), 200, "{}", called.text());
    let called_body = called.json::<Value>();
    assert_eq!(called_body["result"]["isError"], false);

    // reader lacks get_openapi and hidden-route metadata permissions.
    let denied_tool = post(
        &client,
        Some(&reader.key),
        "tools/call",
        json!({ "name": "get_openapi", "arguments": {} }),
    )
    .await;
    assert_problem(&denied_tool, 403, "forbidden");
    let denied_hidden = post(
        &client,
        Some(&reader.key),
        "tools/call",
        json!({ "name": "list_routes", "arguments": { "include_hidden": true } }),
    )
    .await;
    assert_problem(&denied_hidden, 403, "forbidden");
    let denied_resource = post(
        &client,
        Some(&reader.key),
        "resources/read",
        json!({ "uri": "sefir://openapi" }),
    )
    .await;
    assert_problem(&denied_resource, 403, "forbidden");

    // admin has hidden-route and openapi permissions.
    let admin_openapi = post(
        &client,
        Some(&admin.key),
        "tools/call",
        json!({ "name": "get_openapi", "arguments": {} }),
    )
    .await;
    assert_eq!(admin_openapi.status(), 200, "{}", admin_openapi.text());
    let admin_hidden = post(
        &client,
        Some(&admin.key),
        "tools/call",
        json!({ "name": "list_routes", "arguments": { "include_hidden": true } }),
    )
    .await;
    assert_eq!(admin_hidden.status(), 200, "{}", admin_hidden.text());
    let admin_resource = post(
        &client,
        Some(&admin.key),
        "resources/read",
        json!({ "uri": "sefir://routes" }),
    )
    .await;
    assert_eq!(admin_resource.status(), 200, "{}", admin_resource.text());

    // scopes on the credential itself can satisfy permissions without roles.
    let scoped_tools = post(&client, Some(&scoped.key), "tools/list", json!({})).await;
    assert_eq!(scoped_tools.status(), 200, "{}", scoped_tools.text());
    let scoped_call = post(
        &client,
        Some(&scoped.key),
        "tools/call",
        json!({ "name": "list_routes", "arguments": {} }),
    )
    .await;
    assert_problem(&scoped_call, 403, "forbidden");

    // Cookie sessions must present their per-session CSRF token on the POST.
    let session = sessions
        .create("session-user", vec!["reader".to_owned()], Vec::new())
        .await
        .expect("session");
    let cookie = format!("{}={}", sefir_auth_cookie_name(), session.session_token);
    let no_csrf = client
        .post("/mcp")
        .header("cookie", &cookie)
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
        .send()
        .await;
    assert_problem(&no_csrf, 403, "csrf_failed");
    let with_csrf = client
        .post("/mcp")
        .header("cookie", &cookie)
        .header("x-csrf-token", &session.csrf_token)
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
        .send()
        .await;
    assert_eq!(with_csrf.status(), 200, "{}", with_csrf.text());

    // Audit stream contains auth and MCP decisions without raw credentials.
    let events = audit.events();
    assert!(
        events
            .iter()
            .any(|event| event.action == AuditAction::McpAccessAllowed
                && event.subject.as_deref() == Some("reader-1")
                && event.target.as_deref() == Some("method:tools/list"))
    );
    assert!(
        events
            .iter()
            .any(|event| event.action == AuditAction::McpAccessDenied
                && event.reason.as_deref() == Some("mcp_permission_denied")
                && event.target.as_deref() == Some("tool:get_openapi"))
    );
    assert!(
        events
            .iter()
            .any(|event| event.action == AuditAction::McpAccessDenied
                && event.reason.as_deref() == Some("unauthenticated"))
    );
    let serialized = serde_json::to_string(&events).expect("serialize events");
    assert!(!serialized.contains(&reader.key));
    assert!(!serialized.contains(&admin.key));
    assert!(!serialized.contains(&session.csrf_token));
    assert!(!serialized.contains(&session.session_token));
}

#[tokio::test]
async fn rbac_authorizer_supports_permission_overrides() {
    let keys = ApiKeyManager::in_memory();
    let reader = keys
        .issue("custom-1", vec!["custom".to_owned()], Vec::new())
        .await
        .expect("key");
    let auth = AuthService::new().with_api_keys(keys);
    let rbac = Rbac::new()
        .grant("custom", "custom:base")
        .grant("custom", "custom:list-tools")
        .grant("custom", "custom:routes");
    let client = TestClient::new(
        App::new().auth(auth.clone()).mcp(
            McpConfig::new().authorizer(
                McpRbacAuthorizer::new(auth, rbac)
                    .base_permission("custom:base")
                    .tool_permission("list_routes", "custom:routes"),
            ),
        ),
    );
    // The default tools/list permission was not granted.
    let tools = post(&client, Some(&reader.key), "tools/list", json!({})).await;
    assert_problem(&tools, 403, "forbidden");
    let call = post(
        &client,
        Some(&reader.key),
        "tools/call",
        json!({ "name": "list_routes", "arguments": {} }),
    )
    .await;
    assert_eq!(call.status(), 200, "{}", call.text());
}

fn sefir_auth_cookie_name() -> &'static str {
    // `SessionConfig::for_local_development()` uses this non-Secure cookie name.
    "sefir_session"
}

async fn post(client: &TestClient, key: Option<&str>, method: &str, params: Value) -> TestResponse {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params
    });
    let request = client.post("/mcp");
    let request = match key {
        Some(key) => request.bearer(key),
        None => request,
    };
    request.json(&body).send().await
}

fn assert_problem(response: &TestResponse, status: u16, code: &str) {
    assert_eq!(response.status(), status, "body: {}", response.text());
    assert_eq!(
        response.header("content-type"),
        Some("application/problem+json")
    );
    assert_eq!(response.json::<Value>()["code"], code);
}
