//! End-to-end HTTP tests for the Todo example.

use sefir::test::TestClient;
use sefir_example_todo::app;
use serde_json::{Value, json};

#[tokio::test]
async fn todo_lifecycle_works_end_to_end() {
    let client = TestClient::new(app());

    let created = client
        .post("/todos")
        .json(&json!({ "title": "Write integration tests" }))
        .send()
        .await;
    assert_eq!(created.status(), 201);
    assert_eq!(created.header("content-type"), Some("application/json"));
    assert!(created.header("x-request-id").is_some());
    let todo = created.json::<Value>();
    let id = todo["id"].as_str().expect("id is a string").to_owned();
    assert_eq!(todo["title"], "Write integration tests");
    assert_eq!(todo["completed"], false);

    let fetched = client.get(&format!("/todos/{id}")).send().await;
    assert_eq!(fetched.status(), 200);
    assert_eq!(fetched.json::<Value>()["id"], id);

    let updated = client
        .put(&format!("/todos/{id}"))
        .json(&json!({ "completed": true }))
        .send()
        .await;
    assert_eq!(updated.status(), 200);
    let updated = updated.json::<Value>();
    assert_eq!(updated["completed"], true);
    assert_eq!(updated["title"], "Write integration tests");

    let completed = client.get("/todos?completed=true").send().await;
    assert_eq!(completed.status(), 200);
    assert_eq!(completed.json::<Vec<Value>>().len(), 1);

    let open = client.get("/todos?completed=false").send().await;
    assert_eq!(open.status(), 200);
    assert!(open.json::<Vec<Value>>().is_empty());

    let deleted = client.delete(&format!("/todos/{id}")).send().await;
    assert_eq!(deleted.status(), 204);
    assert!(deleted.bytes().is_empty());

    let missing = client.get(&format!("/todos/{id}")).send().await;
    assert_eq!(missing.status(), 404);
    assert_eq!(
        missing.header("content-type"),
        Some("application/problem+json")
    );
    let problem = missing.json::<Value>();
    assert_eq!(problem["code"], "not_found");
    assert_eq!(problem["status"], 404);
    assert_eq!(problem["title"], "Not Found");
    assert_eq!(problem["type"], "https://sefir.rs/problems/not_found");
}

#[tokio::test]
async fn validation_failures_return_field_level_problem_details() {
    let client = TestClient::new(app());

    let empty = client
        .post("/todos")
        .json(&json!({ "title": "" }))
        .send()
        .await;
    assert_eq!(empty.status(), 422);
    assert_eq!(
        empty.header("content-type"),
        Some("application/problem+json")
    );
    let problem = empty.json::<Value>();
    assert_eq!(problem["code"], "validation_error");
    assert_eq!(problem["title"], "Validation failed");
    assert_eq!(problem["errors"][0]["field"], "title");
    assert_eq!(problem["errors"][0]["code"], "length");
    assert_eq!(problem["errors"][0]["message"], "length must be at least 1");

    let too_long = client
        .post("/todos")
        .json(&json!({ "title": "x".repeat(141) }))
        .send()
        .await;
    assert_eq!(too_long.status(), 422);
    let problem = too_long.json::<Value>();
    assert_eq!(problem["errors"][0]["field"], "title");
    assert_eq!(problem["errors"][0]["code"], "length");
    assert_eq!(
        problem["errors"][0]["message"],
        "length must be at most 140"
    );
}

#[tokio::test]
async fn malformed_or_unexpected_bodies_are_rejected_safely() {
    let client = TestClient::new(app());

    let unknown_field = client
        .post("/todos")
        .json(&json!({ "title": "ok", "admin": true }))
        .send()
        .await;
    assert_eq!(unknown_field.status(), 422);
    assert_eq!(
        unknown_field.header("content-type"),
        Some("application/problem+json")
    );
    assert_eq!(unknown_field.json::<Value>()["code"], "invalid_body");

    let invalid_json = client
        .post("/todos")
        .header("content-type", "application/json")
        .body("{ not json")
        .send()
        .await;
    assert_eq!(invalid_json.status(), 400);
    assert_eq!(
        invalid_json.header("content-type"),
        Some("application/problem+json")
    );
    assert_eq!(invalid_json.json::<Value>()["code"], "invalid_json");

    let wrong_content_type = client
        .post("/todos")
        .json(&json!({ "title": "ok" }))
        .header("content-type", "text/plain")
        .send()
        .await;
    assert_eq!(wrong_content_type.status(), 415);
    assert_eq!(
        wrong_content_type.header("content-type"),
        Some("application/problem+json")
    );
    assert_eq!(
        wrong_content_type.json::<Value>()["code"],
        "unsupported_media_type"
    );
}

#[tokio::test]
async fn query_and_path_errors_use_problem_details() {
    let client = TestClient::new(app());

    let bad_query = client.get("/todos?completed=maybe").send().await;
    assert_eq!(bad_query.status(), 400);
    assert_eq!(
        bad_query.header("content-type"),
        Some("application/problem+json")
    );
    assert_eq!(bad_query.json::<Value>()["code"], "invalid_query");

    let bad_path = client.get("/todos/not-a-uuid").send().await;
    assert_eq!(bad_path.status(), 400);
    assert_eq!(
        bad_path.header("content-type"),
        Some("application/problem+json")
    );
    assert_eq!(bad_path.json::<Value>()["code"], "invalid_path");
}

#[tokio::test]
async fn unknown_routes_and_methods_return_problem_details() {
    let client = TestClient::new(app());

    let missing = client.get("/does-not-exist").send().await;
    assert_eq!(missing.status(), 404);
    assert_eq!(
        missing.header("content-type"),
        Some("application/problem+json")
    );
    assert_eq!(missing.json::<Value>()["code"], "not_found");
    let first_id = missing
        .header("x-request-id")
        .expect("request id is generated")
        .to_owned();
    assert!(!first_id.is_empty());

    let wrong_method = client.patch("/todos").send().await;
    assert_eq!(wrong_method.status(), 405);
    assert_eq!(
        wrong_method.header("content-type"),
        Some("application/problem+json")
    );
    assert_eq!(wrong_method.json::<Value>()["code"], "method_not_allowed");
}

#[tokio::test]
async fn openapi_document_matches_runtime_contract() {
    let client = TestClient::new(app());

    let response = client.get("/openapi.json").send().await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.header("content-type"), Some("application/json"));
    let document = response.json::<Value>();
    assert_eq!(document["openapi"], "3.1.0");
    assert_eq!(document["info"]["title"], "Sefir Todo API");
    assert_eq!(document["info"]["version"], "0.1.0");

    let create = &document["paths"]["/todos"]["post"];
    assert_eq!(create["operationId"], "create_todo");
    assert_eq!(create["tags"][0], "todos");
    let schema = &create["requestBody"]["content"]["application/json"]["schema"];
    assert_eq!(schema["type"], "object");
    assert_eq!(schema["required"], json!(["title"]));
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(schema["properties"]["title"]["type"], "string");
    assert_eq!(schema["properties"]["title"]["minLength"], 1);
    assert_eq!(schema["properties"]["title"]["maxLength"], 140);
    assert!(
        schema["properties"]["title"]["description"]
            .as_str()
            .is_some_and(|description| description.contains("Title of the todo item"))
    );

    let get = &document["paths"]["/todos/{id}"]["get"];
    assert_eq!(get["parameters"][0]["name"], "id");
    assert_eq!(get["parameters"][0]["in"], "path");
    assert_eq!(get["parameters"][0]["required"], true);
    assert_eq!(get["parameters"][0]["schema"]["format"], "uuid");

    let delete = &document["paths"]["/todos/{id}"]["delete"];
    assert!(delete["responses"]["204"].is_object());
    assert!(delete["responses"]["204"].get("content").is_none());

    let list = &document["paths"]["/todos"]["get"];
    let completed = list["parameters"]
        .as_array()
        .expect("list parameters")
        .iter()
        .find(|parameter| parameter["name"] == "completed")
        .expect("completed query parameter");
    assert_eq!(completed["in"], "query");
    assert_eq!(completed["required"], false);

    assert!(
        document["components"]["schemas"]["ProblemDetails"].is_object(),
        "ProblemDetails is documented as a shared schema"
    );
}

#[tokio::test]
async fn docs_page_is_served_when_enabled() {
    let client = TestClient::new(app());
    let response = client.get("/docs").send().await;
    assert_eq!(response.status(), 200);
    assert!(
        response
            .header("content-type")
            .is_some_and(|value| value.starts_with("text/html"))
    );
    let html = response.text();
    assert!(html.contains("Sefir Todo API"));
    assert!(html.contains("data-url=\"/openapi.json\""));
    assert!(html.contains("@scalar/api-reference"));
}
