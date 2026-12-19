//! Framework-level tests for validation, schemas, status handling, and errors.
#![cfg(feature = "openapi")]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use sefir::prelude::*;
use sefir::test::TestClient;
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Debug, Deserialize, Schema, Validate)]
struct Address {
    #[validate(length(min = 2, max = 40))]
    city: String,
}

#[derive(Debug, Deserialize, Schema, Validate)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Signup {
    /// Display name shown to other users.
    #[validate(length(min = 2, max = 20))]
    display_name: String,
    #[validate(email)]
    email: String,
    #[validate(range(min = 18, max = 120))]
    age: u8,
    #[validate(length(min = 1, max = 3))]
    tags: Vec<String>,
    #[serde(default)]
    label: String,
    bio: Option<String>,
    #[validate(length(min = 2, max = 10))]
    nickname: Option<String>,
    #[validate(email)]
    backup_email: Option<String>,
    address: Address,
    previous: Vec<Address>,
}

#[post(
    "/signup",
    status = 201,
    tag = "accounts",
    summary = "Create an account",
    description = "Exercises nested and optional validation."
)]
async fn signup(Validated(Json(input)): Validated<Json<Signup>>) -> ApiResult<Json<Value>> {
    Ok(Json(json!({
        "displayName": input.display_name,
        "city": input.address.city,
        "label": input.label,
    })))
}

#[derive(Debug, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
struct PageQuery {
    /// Maximum number of items to return.
    #[validate(range(min = 1, max = 100))]
    limit: Option<u32>,
}

#[get("/items", tag = "items", summary = "List items")]
async fn items(Validated(Query(query)): Validated<Query<PageQuery>>) -> Json<Value> {
    Json(json!({ "limit": query.limit }))
}

#[get("/boom", status = 201, hidden)]
async fn boom() -> ApiResult<Json<Value>> {
    Err(ApiError::internal_from(
        "postgres://admin:super-secret@db.internal/prod",
    ))
}

fn app() -> App {
    App::new()
        .routes(routes![signup, items, boom])
        .openapi("Framework Tests", "1.0.0")
        .openapi_description("Test API")
}

fn valid_signup() -> Value {
    json!({
        "displayName": "Ada",
        "email": "ada@example.com",
        "age": 30,
        "tags": ["rust"],
        "bio": null,
        "address": { "city": "London" },
        "previous": [{ "city": "Paris" }]
    })
}

fn error_for<'a>(problem: &'a Value, field: &str) -> &'a Value {
    problem["errors"]
        .as_array()
        .expect("errors array")
        .iter()
        .find(|error| error["field"] == field)
        .unwrap_or_else(|| panic!("no validation error for field `{field}`: {problem}"))
}

#[tokio::test]
async fn openapi_paths_match_visible_registered_routes() {
    let client = TestClient::new(app());
    let document = client.get("/openapi.json").send().await.json::<Value>();
    let paths = document["paths"].as_object().expect("openapi paths object");
    let mut operations = Vec::new();
    for (path, item) in paths {
        for method in item.as_object().expect("path item object").keys() {
            operations.push((path.clone(), method.clone()));
        }
    }
    operations.sort();
    assert_eq!(
        operations,
        vec![
            ("/items".to_owned(), "get".to_owned()),
            ("/signup".to_owned(), "post".to_owned()),
        ]
    );
    assert!(paths.get("/boom").is_none());
}

#[tokio::test]
async fn valid_nested_payload_is_validated_and_returns_201() {
    let client = TestClient::new(app());
    let response = client.post("/signup").json(&valid_signup()).send().await;
    assert_eq!(response.status(), 201);
    assert_eq!(response.header("content-type"), Some("application/json"));
    let body = response.json::<Value>();
    assert_eq!(body["displayName"], "Ada");
    assert_eq!(body["city"], "London");
    assert_eq!(body["label"], "");
}

#[tokio::test]
async fn validation_reports_every_invalid_field_with_serialized_paths() {
    let client = TestClient::new(app());
    let invalid = json!({
        "displayName": "A",
        "email": "not-an-email",
        "age": 12,
        "tags": [],
        "nickname": "x",
        "backupEmail": "also-bad",
        "address": { "city": "X" },
        "previous": [{ "city": "Y" }]
    });
    let response = client.post("/signup").json(&invalid).send().await;
    assert_eq!(response.status(), 422);
    assert_eq!(
        response.header("content-type"),
        Some("application/problem+json")
    );
    let problem = response.json::<Value>();
    assert_eq!(problem["code"], "validation_error");
    assert_eq!(problem["title"], "Validation failed");

    let expectations = [
        ("displayName", "length", "length must be at least 2"),
        ("email", "email", "must be a valid email address"),
        ("age", "range", "must be between 18 and 120"),
        ("tags", "length", "length must be at least 1"),
        ("nickname", "length", "length must be at least 2"),
        ("backupEmail", "email", "must be a valid email address"),
        ("address.city", "length", "length must be at least 2"),
        ("previous[0].city", "length", "length must be at least 2"),
    ];
    for (field, code, message) in expectations {
        let error = error_for(&problem, field);
        assert_eq!(error["code"], code, "field `{field}` code");
        assert_eq!(error["message"], message, "field `{field}` message");
    }
    assert!(
        problem["errors"]
            .as_array()
            .is_some_and(|errors| errors.len() == expectations.len()),
        "unexpected extra errors: {problem}"
    );
}

#[tokio::test]
async fn openapi_schema_reflects_validation_rules_and_renames() {
    let client = TestClient::new(app());
    let document = client.get("/openapi.json").send().await.json::<Value>();
    let schema = &document["paths"]["/signup"]["post"]["requestBody"]["content"]["application/json"]
        ["schema"];

    assert_eq!(
        schema["required"],
        json!(["displayName", "email", "age", "tags", "address", "previous"])
    );
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(
        schema["properties"]["displayName"]["description"],
        "Display name shown to other users."
    );
    assert_eq!(schema["properties"]["displayName"]["minLength"], 2);
    assert_eq!(schema["properties"]["displayName"]["maxLength"], 20);
    assert_eq!(schema["properties"]["email"]["format"], "email");
    assert_eq!(schema["properties"]["age"]["minimum"], 18.0);
    assert_eq!(schema["properties"]["age"]["maximum"], 120.0);
    assert_eq!(schema["properties"]["tags"]["type"], "array");
    assert_eq!(schema["properties"]["tags"]["minItems"], 1);
    assert_eq!(schema["properties"]["tags"]["maxItems"], 3);

    // `label` has `#[serde(default)]`, so it is documented but not required.
    assert_eq!(schema["properties"]["label"]["type"], "string");
    // Optional fields are nullable and constraints live on the non-null branch.
    let bio = &schema["properties"]["bio"];
    assert_eq!(bio["anyOf"][0]["type"], "string");
    assert_eq!(bio["anyOf"][1]["type"], "null");
    let nickname = &schema["properties"]["nickname"];
    assert_eq!(nickname["anyOf"][0]["minLength"], 2);
    assert_eq!(nickname["anyOf"][0]["maxLength"], 10);
    assert_eq!(nickname["anyOf"][1]["type"], "null");
    assert_eq!(
        schema["properties"]["address"]["properties"]["city"]["minLength"],
        2
    );
    assert_eq!(
        schema["properties"]["previous"]["items"]["properties"]["city"]["maxLength"],
        40
    );
}

#[tokio::test]
async fn validated_query_parameters_return_field_errors() {
    let client = TestClient::new(app());

    let missing = client.get("/items").send().await;
    assert_eq!(missing.status(), 200);
    assert_eq!(missing.json::<Value>()["limit"], Value::Null);

    let valid = client.get("/items?limit=50").send().await;
    assert_eq!(valid.status(), 200);
    assert_eq!(valid.json::<Value>()["limit"], 50);

    for invalid in ["0", "101"] {
        let response = client.get(&format!("/items?limit={invalid}")).send().await;
        assert_eq!(response.status(), 422);
        assert_eq!(
            response.header("content-type"),
            Some("application/problem+json")
        );
        let problem = response.json::<Value>();
        assert_eq!(problem["code"], "validation_error");
        assert_eq!(error_for(&problem, "limit")["code"], "range");
    }

    let malformed = client.get("/items?limit=abc").send().await;
    assert_eq!(malformed.status(), 400);
    assert_eq!(malformed.json::<Value>()["code"], "invalid_query");

    let document = client.get("/openapi.json").send().await.json::<Value>();
    let parameters = document["paths"]["/items"]["get"]["parameters"]
        .as_array()
        .expect("parameters");
    let limit = parameters
        .iter()
        .find(|parameter| parameter["name"] == "limit")
        .expect("limit parameter");
    assert_eq!(limit["in"], "query");
    assert_eq!(limit["required"], false);
    assert_eq!(limit["schema"]["anyOf"][0]["minimum"], 1.0);
    assert_eq!(limit["schema"]["anyOf"][0]["maximum"], 100.0);
    assert_eq!(limit["description"], "Maximum number of items to return.");
}

#[tokio::test]
async fn internal_errors_do_not_leak_details_and_keep_their_status() {
    let client = TestClient::new(app());
    let response = client.get("/boom").send().await;
    assert_eq!(response.status(), 500);
    assert_eq!(
        response.header("content-type"),
        Some("application/problem+json")
    );
    let text = response.text();
    assert!(!text.contains("super-secret"));
    assert!(!text.contains("postgres"));
    assert!(!text.contains("db.internal"));
    let problem = serde_json::from_str::<Value>(&text).expect("problem JSON");
    assert_eq!(problem["code"], "internal_error");
    assert_eq!(problem["detail"], "An unexpected error occurred.");
    assert_eq!(problem["status"], 500);

    // Hidden routes stay callable but are omitted from the OpenAPI document.
    let document = client.get("/openapi.json").send().await.json::<Value>();
    assert!(document["paths"].get("/boom").is_none());
}

#[tokio::test]
async fn oversized_json_bodies_are_rejected_with_413() {
    let client = TestClient::new(app());
    let mut payload = valid_signup();
    payload["displayName"] = json!("A".repeat(3 * 1024 * 1024));
    let response = client.post("/signup").json(&payload).send().await;
    assert_eq!(response.status(), 413);
    assert_eq!(
        response.header("content-type"),
        Some("application/problem+json")
    );
    let problem = response.json::<Value>();
    assert_eq!(problem["code"], "payload_too_large");
}

#[tokio::test]
async fn client_supplied_request_ids_are_replaced() {
    let client = TestClient::new(app());
    let response = client
        .get("/items")
        .header("x-request-id", "attacker-controlled")
        .send()
        .await;
    assert_eq!(response.status(), 200);
    let request_id = response
        .header("x-request-id")
        .expect("response has a request id");
    assert_ne!(request_id, "attacker-controlled");
    assert_eq!(request_id.len(), 36, "expected a generated UUID");
}
