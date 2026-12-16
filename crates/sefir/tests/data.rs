//! Integration tests for the optional `data` facade feature.
#![cfg(feature = "data")]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::response::{IntoResponse, Response};
use sefir::prelude::*;
use sefir::test::TestClient;
use serde_json::{Value, json};

#[derive(Clone, Default)]
struct Counter(Arc<AtomicU64>);

#[post("/orders")]
async fn create_order(State(counter): State<Counter>, Json(body): Json<Value>) -> Json<Value> {
    let call = counter.0.fetch_add(1, Ordering::SeqCst) + 1;
    Json(json!({ "call": call, "body": body }))
}

#[get("/doc")]
async fn get_doc(pre: Preconditions) -> Response {
    let etag = ETag::new("v1");
    if pre.is_not_modified(&etag) {
        return not_modified(&etag);
    }
    with_etag(Json(json!({ "version": 1 })).into_response(), &etag)
}

#[put("/doc")]
async fn update_doc(pre: Preconditions, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let etag = ETag::new("v1");
    pre.require_if_match(&etag)?;
    Ok(Json(body))
}

#[tokio::test]
async fn app_idempotency_replays_repeated_requests() {
    let client = TestClient::new(
        App::new()
            .state(Counter::default())
            .routes(routes![create_order])
            .idempotency(Idempotency::in_memory(IdempotencyConfig::default())),
    );
    let body = json!({ "item": "book" });
    let first = client
        .post("/orders")
        .header("idempotency-key", "order-1")
        .json(&body)
        .send()
        .await;
    assert_eq!(first.status(), 200);
    assert_eq!(first.json::<Value>()["call"], 1);

    let replay = client
        .post("/orders")
        .header("idempotency-key", "order-1")
        .json(&body)
        .send()
        .await;
    assert_eq!(replay.status(), 200);
    assert_eq!(replay.json::<Value>()["call"], 1);
    assert_eq!(replay.header("x-idempotency-replayed"), Some("true"));

    let conflict = client
        .post("/orders")
        .header("idempotency-key", "order-1")
        .json(&json!({ "item": "different" }))
        .send()
        .await;
    assert_eq!(conflict.status(), 409);
    assert_eq!(conflict.json::<Value>()["code"], "idempotency_conflict");
}

#[tokio::test]
async fn etag_preconditions_work_through_the_facade() {
    let client = TestClient::new(App::new().routes(routes![get_doc, update_doc]));

    let fetched = client.get("/doc").send().await;
    assert_eq!(fetched.status(), 200);
    assert_eq!(fetched.header("etag"), Some("\"v1\""));

    let cached = client
        .get("/doc")
        .header("if-none-match", "\"v1\"")
        .send()
        .await;
    assert_eq!(cached.status(), 304);
    assert_eq!(cached.header("etag"), Some("\"v1\""));

    let missing = client.put("/doc").json(&json!({})).send().await;
    assert_eq!(missing.status(), 428);
    assert_eq!(missing.json::<Value>()["code"], "precondition_required");

    let wrong = client
        .put("/doc")
        .header("if-match", "\"v0\"")
        .json(&json!({}))
        .send()
        .await;
    assert_eq!(wrong.status(), 412);
    assert_eq!(wrong.json::<Value>()["code"], "precondition_failed");

    let ok = client
        .put("/doc")
        .header("if-match", "\"v1\"")
        .json(&json!({ "version": 2 }))
        .send()
        .await;
    assert_eq!(ok.status(), 200);
}
