//! Integration tests for the read-only MCP endpoint.
#![cfg(feature = "mcp")]

use sefir::prelude::*;
use sefir::test::{TestClient, TestResponse};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Default, Deserialize, Schema)]
#[serde(deny_unknown_fields)]
struct PageQuery {
    search: Option<String>,
}

#[derive(Debug, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
struct CreateItem {
    #[validate(length(min = 1, max = 20))]
    name: String,
}

#[derive(Debug, Serialize, Schema)]
struct Item {
    id: u64,
    name: String,
}

#[get("/items", tag = "items", summary = "List items")]
async fn list_items(Query(query): Query<PageQuery>) -> Json<Vec<Item>> {
    let _ = query.search;
    Json(Vec::new())
}

#[post(
    "/items",
    status = 201,
    tag = "items",
    summary = "Create an item",
    body_limit = 4096
)]
async fn create_item(Validated(Json(input)): Validated<Json<CreateItem>>) -> ApiResult<Json<Item>> {
    Ok(Json(Item {
        id: 1,
        name: input.name,
    }))
}

#[get("/hidden", hidden)]
async fn hidden_route() -> Json<&'static str> {
    Json("hidden")
}

fn app() -> App {
    App::new()
        .routes(routes![list_items, create_item, hidden_route])
        .openapi("MCP Test API", "1.0.0")
        .mcp(McpConfig::new().server_name("Sefir Test"))
}

fn assert_problem(response: &TestResponse, status: u16, code: &str) {
    assert_eq!(response.status(), status, "body: {}", response.text());
    assert_eq!(
        response.header("content-type"),
        Some("application/problem+json")
    );
    assert_eq!(response.json::<Value>()["code"], code);
}

async fn rpc(client: &TestClient, method: &str, params: Value) -> TestResponse {
    let response = client
        .post("/mcp")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params
        }))
        .send()
        .await;
    assert_eq!(response.status(), 200, "body: {}", response.text());
    assert_eq!(
        response.header("content-type"),
        Some("application/json"),
        "body: {}",
        response.text()
    );
    assert_eq!(response.header("cache-control"), Some("no-store"));
    response
}

async fn call_tool(client: &TestClient, name: &str, arguments: Value) -> Value {
    let response = rpc(
        client,
        "tools/call",
        json!({ "name": name, "arguments": arguments }),
    )
    .await;
    let body = response.json::<Value>();
    assert!(body.get("error").is_none(), "unexpected error: {body}");
    body["result"].clone()
}

#[tokio::test]
async fn initialize_tools_resources_and_prompts_expose_route_metadata() {
    let client = TestClient::new(app());

    let init = rpc(
        &client,
        "initialize",
        json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "test", "version": "1.0" }
        }),
    )
    .await
    .json::<Value>();
    assert_eq!(init["jsonrpc"], "2.0");
    assert_eq!(init["id"], 1);
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(init["result"]["serverInfo"]["name"], "Sefir Test");
    assert_eq!(
        init["result"]["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );
    assert!(init["result"]["capabilities"]["tools"].is_object());
    assert!(init["result"]["capabilities"]["resources"].is_object());
    assert!(init["result"]["capabilities"]["prompts"].is_object());
    assert!(
        init["result"]["instructions"]
            .as_str()
            .expect("instructions")
            .contains("Sefir")
    );

    // Notifications receive 202 Accepted with an empty body.
    let notification = client
        .post("/mcp")
        .json(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
        .send()
        .await;
    assert_eq!(notification.status(), 202);
    assert!(notification.bytes().is_empty());

    let ping = rpc(&client, "ping", json!({})).await.json::<Value>();
    assert_eq!(ping["result"], json!({}));

    // tools/list advertises the four read-only tools.
    let tools = rpc(&client, "tools/list", json!({})).await.json::<Value>();
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    assert_eq!(
        names,
        ["list_routes", "get_route", "get_openapi", "framework_info"]
    );
    for tool in tools["result"]["tools"].as_array().expect("tools") {
        assert_eq!(tool["inputSchema"]["type"], "object");
    }

    // list_routes hides hidden routes by default and supports filters.
    let listed = call_tool(&client, "list_routes", json!({})).await;
    assert_eq!(listed["isError"], false);
    let routes = listed["structuredContent"]["routes"]
        .as_array()
        .expect("routes");
    assert_eq!(listed["structuredContent"]["count"], 2);
    assert!(routes.iter().all(|route| route["path"] != "/hidden"));
    assert!(
        routes
            .iter()
            .any(|route| route["method"] == "GET" && route["path"] == "/items")
    );
    assert!(
        routes
            .iter()
            .any(|route| route["method"] == "POST" && route["path"] == "/items")
    );
    assert!(
        listed["content"][0]["text"]
            .as_str()
            .expect("text")
            .contains("\"path\": \"/items\"")
    );

    let denied_hidden = call_tool(&client, "list_routes", json!({ "include_hidden": true })).await;
    assert_eq!(denied_hidden["isError"], true);
    assert!(
        denied_hidden["content"][0]["text"]
            .as_str()
            .expect("text")
            .contains("disabled by server policy")
    );

    let tagged = call_tool(&client, "list_routes", json!({ "tag": "ITEMS" })).await;
    assert_eq!(tagged["structuredContent"]["count"], 2);
    let only_get = call_tool(&client, "list_routes", json!({ "method": "get" })).await;
    assert_eq!(only_get["structuredContent"]["count"], 1);
    assert_eq!(only_get["structuredContent"]["routes"][0]["path"], "/items");
    let hidden_lookup = call_tool(
        &client,
        "get_route",
        json!({ "method": "GET", "path": "/hidden" }),
    )
    .await;
    assert_eq!(hidden_lookup["isError"], true);
    assert!(
        hidden_lookup["content"][0]["text"]
            .as_str()
            .expect("text")
            .contains("not found")
    );

    // get_route returns parameters, body/response schemas, limit, and tags.
    let detail = call_tool(
        &client,
        "get_route",
        json!({ "method": "POST", "path": "/items" }),
    )
    .await;
    assert_eq!(detail["isError"], false);
    let route = &detail["structuredContent"];
    assert_eq!(route["operationId"], "create_item");
    assert_eq!(route["status"], 201);
    assert_eq!(route["bodyLimit"], 4096);
    assert_eq!(route["tags"], json!(["items"]));
    assert_eq!(route["requestBody"]["required"], true);
    assert_eq!(route["requestBody"]["schema"]["type"], "object");
    assert_eq!(route["response"]["status"], 201);
    assert_eq!(route["response"]["schema"]["type"], "object");

    let get_detail = call_tool(
        &client,
        "get_route",
        json!({ "method": "GET", "path": "/items" }),
    )
    .await;
    assert_eq!(get_detail["structuredContent"]["operationId"], "list_items");
    assert!(
        get_detail["structuredContent"]["parameters"]
            .as_array()
            .is_some_and(|params| params.iter().any(|param| param["name"] == "search"))
    );

    let missing = call_tool(
        &client,
        "get_route",
        json!({ "method": "DELETE", "path": "/missing" }),
    )
    .await;
    assert_eq!(missing["isError"], true);
    assert!(
        missing["content"][0]["text"]
            .as_str()
            .expect("text")
            .contains("not found")
    );
    let bad_args = call_tool(&client, "get_route", json!({})).await;
    assert_eq!(bad_args["isError"], true);

    // OpenAPI document and framework info.
    let openapi = call_tool(&client, "get_openapi", json!({})).await;
    let doc = &openapi["structuredContent"];
    assert_eq!(doc["openapi"], "3.1.0");
    assert_eq!(doc["info"]["title"], "MCP Test API");
    assert!(doc["paths"]["/items"]["get"].is_object());
    assert!(doc["paths"]["/items"]["post"].is_object());
    assert!(doc["paths"].get("/hidden").is_none());
    assert!(
        openapi["content"][0]["text"]
            .as_str()
            .expect("text")
            .contains("\"openapi\": \"3.1.0\"")
    );

    let info = call_tool(&client, "framework_info", json!({})).await;
    let info = &info["structuredContent"];
    assert_eq!(info["name"], "sefir");
    assert_eq!(info["mcp"]["endpoint"], "/mcp");
    assert_eq!(info["mcp"]["readOnly"], true);
    assert_eq!(info["mcp"]["allowHiddenRoutes"], false);
    assert_eq!(info["registeredRoutes"], 3);
    let features: Vec<&str> = info["features"]
        .as_array()
        .expect("features")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(features.contains(&"openapi"));
    assert!(features.contains(&"mcp"));

    // Resources.
    let resources = rpc(&client, "resources/list", json!({}))
        .await
        .json::<Value>();
    let uris: Vec<&str> = resources["result"]["resources"]
        .as_array()
        .expect("resources")
        .iter()
        .filter_map(|resource| resource["uri"].as_str())
        .collect();
    assert_eq!(
        uris,
        ["sefir://routes", "sefir://openapi", "sefir://framework"]
    );
    let routes_resource = rpc(
        &client,
        "resources/read",
        json!({ "uri": "sefir://routes" }),
    )
    .await
    .json::<Value>();
    let text = routes_resource["result"]["contents"][0]["text"]
        .as_str()
        .expect("text");
    assert!(!text.contains("\"/hidden\""));
    assert!(text.contains("\"/items\""));
    let framework_resource = rpc(
        &client,
        "resources/read",
        json!({ "uri": "sefir://framework" }),
    )
    .await
    .json::<Value>();
    assert_eq!(
        framework_resource["result"]["contents"][0]["mimeType"],
        "text/markdown"
    );
    assert!(
        framework_resource["result"]["contents"][0]["text"]
            .as_str()
            .expect("text")
            .contains("Sefir framework guide")
    );

    // Prompts.
    let prompts = rpc(&client, "prompts/list", json!({}))
        .await
        .json::<Value>();
    assert_eq!(prompts["result"]["prompts"][0]["name"], "sefir_route_guide");
    let prompt = rpc(
        &client,
        "prompts/get",
        json!({
            "name": "sefir_route_guide",
            "arguments": { "task": "Add a todo archive route" }
        }),
    )
    .await
    .json::<Value>();
    let prompt_text = prompt["result"]["messages"][0]["content"]["text"]
        .as_str()
        .expect("prompt text");
    assert!(prompt_text.contains("Add a todo archive route"));
    assert!(prompt_text.contains("Schema"));
}

#[tokio::test]
async fn protocol_errors_unknown_tools_and_bad_inputs_are_handled() {
    let client = TestClient::new(app());

    let parse_error = client
        .post("/mcp")
        .header("content-type", "application/json")
        .body("{not valid json")
        .send()
        .await;
    assert_eq!(parse_error.status(), 400);
    let body = parse_error.json::<Value>();
    assert_eq!(body["error"]["code"], -32700);

    let bad_version = client
        .post("/mcp")
        .json(&json!({ "jsonrpc": "1.0", "id": 2, "method": "ping" }))
        .send()
        .await
        .json::<Value>();
    assert_eq!(bad_version["error"]["code"], -32600);

    let batch = client
        .post("/mcp")
        .json(&json!([{ "jsonrpc": "2.0", "id": 1, "method": "ping" }]))
        .send()
        .await
        .json::<Value>();
    assert_eq!(batch["error"]["code"], -32600);

    let unknown_method = rpc(&client, "does/not/exist", json!({}))
        .await
        .json::<Value>();
    assert_eq!(unknown_method["error"]["code"], -32601);

    let unknown_tool = rpc(
        &client,
        "tools/call",
        json!({ "name": "drop_database", "arguments": {} }),
    )
    .await
    .json::<Value>();
    assert_eq!(unknown_tool["error"]["code"], -32602);

    let bad_arguments = rpc(
        &client,
        "tools/call",
        json!({ "name": "list_routes", "arguments": "nope" }),
    )
    .await
    .json::<Value>();
    assert_eq!(bad_arguments["error"]["code"], -32602);

    let missing_resource = rpc(
        &client,
        "resources/read",
        json!({ "uri": "sefir://missing" }),
    )
    .await
    .json::<Value>();
    assert_eq!(missing_resource["error"]["code"], -32002);

    let unknown_prompt = rpc(&client, "prompts/get", json!({ "name": "unknown_prompt" }))
        .await
        .json::<Value>();
    assert_eq!(unknown_prompt["error"]["code"], -32602);

    // Streamable HTTP GET is not offered (no server-initiated SSE stream).
    let get = client.get("/mcp").send().await;
    assert_eq!(get.status(), 405);
}

#[tokio::test]
async fn optional_bearer_token_protects_every_mcp_request() {
    let config = McpConfig::new().bearer_token("mcp-secret-token");
    let debug = format!("{config:?}");
    assert!(!debug.contains("mcp-secret-token"));
    assert!(debug.contains("[REDACTED]"));
    let client = TestClient::new(App::new().routes(routes![list_items]).mcp(config));

    let init = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" });
    let missing = client.post("/mcp").json(&init).send().await;
    assert_problem(&missing, 401, "unauthorized");
    assert_eq!(missing.header("www-authenticate"), Some("Bearer"));
    assert_eq!(missing.header("cache-control"), Some("no-store"));

    let wrong = client
        .post("/mcp")
        .bearer("wrong-token")
        .json(&init)
        .send()
        .await;
    assert_problem(&wrong, 401, "unauthorized");
    let malformed = client
        .post("/mcp")
        .header("authorization", "Basic abc")
        .json(&init)
        .send()
        .await;
    assert_problem(&malformed, 401, "unauthorized");

    let allowed = client
        .post("/mcp")
        .bearer("mcp-secret-token")
        .json(&init)
        .send()
        .await;
    assert_eq!(allowed.status(), 200, "{}", allowed.text());
    assert_eq!(
        allowed.json::<Value>()["result"]["protocolVersion"],
        "2025-06-18"
    );

    let notification = client
        .post("/mcp")
        .bearer("mcp-secret-token")
        .json(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
        .send()
        .await;
    assert_eq!(notification.status(), 202);
}

#[tokio::test]
async fn custom_authorizer_guards_mcp_requests() {
    struct HeaderGate;

    #[async_trait::async_trait]
    impl McpAuthorizer for HeaderGate {
        async fn authorize(
            &self,
            headers: &http::HeaderMap,
            _operation: &McpOperation<'_>,
        ) -> Result<(), ApiError> {
            if headers
                .get("x-mcp-key")
                .and_then(|value| value.to_str().ok())
                == Some("allow")
            {
                Ok(())
            } else {
                Err(ApiError::forbidden("MCP authorizer rejected the request."))
            }
        }
    }

    let config = McpConfig::new().authorizer(HeaderGate);
    let debug = format!("{config:?}");
    assert!(debug.contains("authorizer: true"), "{debug}");
    let client = TestClient::new(App::new().routes(routes![list_items]).mcp(config));
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" });

    let denied = client.post("/mcp").json(&body).send().await;
    assert_eq!(denied.status(), 403);
    assert_eq!(denied.json::<Value>()["code"], "forbidden");
    assert_eq!(denied.header("cache-control"), Some("no-store"));

    let allowed = client
        .post("/mcp")
        .header("x-mcp-key", "allow")
        .json(&body)
        .send()
        .await;
    assert_eq!(allowed.status(), 200);
    assert_eq!(allowed.json::<Value>()["result"], json!({}));
}

#[tokio::test]
async fn config_custom_path_negotiation_instructions_and_production_preflight() {
    let default_config = McpConfig::new();
    assert_eq!(default_config.path, "/mcp");
    assert_eq!(default_config.server_name, "sefir");
    assert!(!default_config.allow_in_production);

    let app_with_mcp = app();
    let issues = app_with_mcp.production_issues();
    assert!(
        issues.iter().any(|issue| issue.contains("MCP endpoint")),
        "{issues:?}"
    );

    let allowed = app().mcp(
        McpConfig::new()
            .path("/ai/mcp")
            .server_name("Custom MCP")
            .instructions("Use the custom instructions.")
            .allow_in_production(true),
    );
    assert!(
        !allowed
            .production_issues()
            .iter()
            .any(|issue| issue.contains("MCP endpoint"))
    );
    let client = TestClient::new(allowed);

    let old_path = client.post("/mcp").json(&json!({})).send().await;
    assert_eq!(old_path.status(), 404);

    let init = client
        .post("/ai/mcp")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": "init-1",
            "method": "initialize",
            "params": { "protocolVersion": "2024-11-05" }
        }))
        .send()
        .await
        .json::<Value>();
    assert_eq!(init["id"], "init-1");
    assert_eq!(init["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(init["result"]["serverInfo"]["name"], "Custom MCP");
    assert_eq!(
        init["result"]["instructions"],
        "Use the custom instructions."
    );

    let unsupported = client
        .post("/ai/mcp")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "initialize",
            "params": { "protocolVersion": "1999-01-01" }
        }))
        .send()
        .await
        .json::<Value>();
    assert_eq!(unsupported["result"]["protocolVersion"], "2025-06-18");

    assert!(McpConfig::new().try_path("mcp").is_err());
    assert!(McpConfig::new().try_path("/").is_err());
    assert!(McpConfig::new().try_bearer_token("").is_err());
    assert!(McpConfig::new().try_bearer_token("with space").is_err());
    assert!(
        McpConfig::new()
            .try_path("/ok")
            .and_then(|config| config.try_bearer_token("token"))
            .is_ok()
    );
}

#[tokio::test]
async fn hidden_routes_policy_controls_tools_and_resources() {
    let client = TestClient::new(
        App::new()
            .routes(routes![list_items, create_item, hidden_route])
            .openapi("MCP Hidden Test API", "1.0.0")
            .mcp(
                McpConfig::new()
                    .server_name("Sefir Hidden Test")
                    .allow_hidden_routes(true),
            ),
    );
    let listed = call_tool(&client, "list_routes", json!({ "include_hidden": true })).await;
    assert_eq!(listed["isError"], false);
    assert_eq!(listed["structuredContent"]["count"], 3);
    assert!(
        listed["structuredContent"]["routes"]
            .as_array()
            .expect("routes")
            .iter()
            .any(|route| route["path"] == "/hidden" && route["hidden"] == true)
    );
    let detail = call_tool(
        &client,
        "get_route",
        json!({ "method": "GET", "path": "/hidden" }),
    )
    .await;
    assert_eq!(detail["isError"], false);
    assert_eq!(detail["structuredContent"]["hidden"], true);
    let resource = rpc(
        &client,
        "resources/read",
        json!({ "uri": "sefir://routes" }),
    )
    .await
    .json::<Value>();
    let text = resource["result"]["contents"][0]["text"]
        .as_str()
        .expect("text");
    assert!(text.contains("\"/hidden\""));
    let info = call_tool(&client, "framework_info", json!({})).await;
    assert_eq!(info["structuredContent"]["mcp"]["allowHiddenRoutes"], true);
}

#[tokio::test]
async fn authorizer_receives_parsed_operation_details() {
    use std::sync::{Arc, Mutex};

    type RecordedOperation = (String, Option<String>, bool, bool);
    type Recorded = Arc<Mutex<Vec<RecordedOperation>>>;

    #[derive(Clone, Default)]
    struct Recorder(Recorded);

    #[async_trait::async_trait]
    impl McpAuthorizer for Recorder {
        async fn authorize(
            &self,
            _headers: &http::HeaderMap,
            operation: &McpOperation<'_>,
        ) -> Result<(), ApiError> {
            self.0.lock().expect("lock").push((
                operation.method.to_owned(),
                operation.tool.or(operation.resource).map(str::to_owned),
                operation.include_hidden,
                operation.notification,
            ));
            Ok(())
        }
    }

    let recorder = Recorder::default();
    let client = TestClient::new(
        App::new()
            .routes(routes![list_items, hidden_route])
            .openapi("MCP Operation Test API", "1.0.0")
            .mcp(
                McpConfig::new()
                    .allow_hidden_routes(true)
                    .authorizer(recorder.clone()),
            ),
    );
    let _ = call_tool(&client, "list_routes", json!({ "include_hidden": true })).await;
    let _ = rpc(
        &client,
        "resources/read",
        json!({ "uri": "sefir://routes" }),
    )
    .await;
    let notification = client
        .post("/mcp")
        .json(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
        .send()
        .await;
    assert_eq!(notification.status(), 202);
    let recorded = recorder.0.lock().expect("lock").clone();
    assert_eq!(
        recorded,
        vec![
            (
                "tools/call".to_owned(),
                Some("list_routes".to_owned()),
                true,
                false
            ),
            (
                "resources/read".to_owned(),
                Some("sefir://routes".to_owned()),
                true,
                false
            ),
            ("notifications/initialized".to_owned(), None, false, true),
        ]
    );
}

#[tokio::test]
async fn mcp_json_depth_and_body_size_are_bounded() {
    let client = TestClient::new(app());
    let deep = format!("{}1{}", "[".repeat(512), "]".repeat(512));
    let nested = client
        .post("/mcp")
        .header("content-type", "application/json")
        .body(deep)
        .send()
        .await;
    assert_eq!(nested.status(), 400, "body: {}", nested.text());
    let nested_body = nested.json::<Value>();
    assert_eq!(nested_body["jsonrpc"], "2.0");
    assert_eq!(nested_body["error"]["code"], -32700);

    let mut huge = br#"{"jsonrpc":"2.0","id":1,"method":"ping","pad":""#.to_vec();
    huge.resize(2 * 1024 * 1024 + 64, b'a');
    huge.extend_from_slice(br#""}"#);
    let oversized = client
        .post("/mcp")
        .header("content-type", "application/json")
        .body(huge)
        .send()
        .await;
    assert_eq!(oversized.status(), 413, "body: {}", oversized.text());
    assert_eq!(oversized.json::<Value>()["code"], "payload_too_large");
}

#[tokio::test]
async fn mcp_uses_the_application_rate_limiter() {
    let client = TestClient::new(
        App::new()
            .security(
                Security::new().rate_limit(RateLimit::new(2, std::time::Duration::from_secs(60))),
            )
            .routes(routes![list_items])
            .mcp(McpConfig::new()),
    );
    let peer = "203.0.113.20:40000".parse().expect("peer");
    for _ in 0..2 {
        let response = client
            .post("/mcp")
            .peer_addr(peer)
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
            .send()
            .await;
        assert_eq!(response.status(), 200, "{}", response.text());
    }
    let limited = client
        .post("/mcp")
        .peer_addr(peer)
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
        .send()
        .await;
    assert_eq!(limited.status(), 429, "{}", limited.text());
    assert_eq!(limited.json::<Value>()["code"], "rate_limited");
    assert!(limited.header("retry-after").is_some());
}

#[tokio::test]
async fn mcp_streamable_http_handshake_matches_client_flows() {
    let client = TestClient::new(app());
    let accept = "application/json, text/event-stream";
    let init = client
        .post("/mcp")
        .header("accept", accept)
        .header("content-type", "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "compat-smoke", "version": "1.0" }
            }
        }))
        .send()
        .await;
    assert_eq!(init.status(), 200, "{}", init.text());
    assert_eq!(init.header("content-type"), Some("application/json"));
    assert_eq!(init.header("cache-control"), Some("no-store"));
    assert_eq!(
        init.json::<Value>()["result"]["protocolVersion"],
        "2025-06-18"
    );

    let initialized = client
        .post("/mcp")
        .header("accept", accept)
        .header("mcp-protocol-version", "2025-06-18")
        .json(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
        .send()
        .await;
    assert_eq!(initialized.status(), 202);
    assert!(initialized.bytes().is_empty());

    let listed = client
        .post("/mcp")
        .header("accept", accept)
        .header("mcp-protocol-version", "2025-06-18")
        .json(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }))
        .send()
        .await;
    assert_eq!(listed.status(), 200, "{}", listed.text());
    let listed_body = listed.json::<Value>();
    let names: Vec<&str> = listed_body["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    assert!(names.contains(&"list_routes"));

    let called = client
        .post("/mcp")
        .header("accept", accept)
        .header("mcp-protocol-version", "2025-06-18")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": "call-1",
            "method": "tools/call",
            "params": { "name": "framework_info", "arguments": {} }
        }))
        .send()
        .await;
    assert_eq!(called.status(), 200, "{}", called.text());
    let body = called.json::<Value>();
    assert_eq!(body["id"], "call-1");
    assert_eq!(body["result"]["isError"], false);
    assert_eq!(body["result"]["structuredContent"]["name"], "sefir");
}
