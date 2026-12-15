//! Verifies that the facade works without the `openapi` feature and that
//! route macros do not require DTOs to implement `Schema` in that mode.
#![cfg(not(feature = "openapi"))]

use sefir::prelude::*;
use sefir::test::TestClient;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct Echo {
    message: String,
}

#[get("/ping")]
async fn ping() -> Json<&'static str> {
    Json("pong")
}

#[post("/echo", status = 201)]
async fn echo(Json(input): Json<Echo>) -> Json<String> {
    Json(input.message)
}

#[tokio::test]
async fn handlers_work_without_openapi_feature() {
    let client = TestClient::new(App::new().routes(routes![ping, echo]));

    let ping = client.get("/ping").send().await;
    assert_eq!(ping.status(), 200);
    assert_eq!(ping.json::<String>(), "pong");

    let echo = client
        .post("/echo")
        .json(&serde_json::json!({ "message": "hello" }))
        .send()
        .await;
    assert_eq!(echo.status(), 201);
    assert_eq!(echo.json::<String>(), "hello");

    let missing = client.get("/openapi.json").send().await;
    assert_eq!(missing.status(), 404);
    assert_eq!(
        missing.header("content-type"),
        Some("application/problem+json")
    );
}
