//! Integration tests for the optional `observe` feature.
#![cfg(feature = "observe")]

use sefir::prelude::*;
use sefir::test::TestClient;
use serde_json::Value;

#[get("/ping")]
async fn ping() -> Json<&'static str> {
    Json("pong")
}

#[tokio::test]
async fn observe_mounts_metrics_liveness_and_readiness() {
    let client = TestClient::new(
        App::new()
            .routes(routes![ping])
            .observe(ObserveConfig::new().health_check("ok", || async { Ok(()) })),
    );

    let liveness = client.get("/healthz").send().await;
    assert_eq!(liveness.status(), 200);
    assert_eq!(liveness.json::<Value>()["status"], "ok");

    let ready = client.get("/readyz").send().await;
    assert_eq!(ready.status(), 200);
    assert_eq!(ready.json::<Value>()["status"], "ok");

    let ping = client.get("/ping").send().await;
    assert_eq!(ping.status(), 200);
    let missing = client.get("/missing").send().await;
    assert_eq!(missing.status(), 404);

    let metrics = client.get("/metrics").send().await;
    assert_eq!(metrics.status(), 200);
    assert_eq!(
        metrics.header("content-type"),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    let text = metrics.text();
    assert!(
        text.contains("sefir_http_requests_total{method=\"GET\",status=\"200\"}"),
        "{text}"
    );
    assert!(
        text.contains("sefir_http_requests_total{method=\"GET\",status=\"404\"}"),
        "{text}"
    );
    assert!(
        text.contains("sefir_http_request_duration_seconds_bucket"),
        "{text}"
    );
}

#[tokio::test]
async fn failing_readiness_returns_503_and_redacts_details_by_default() {
    let client = TestClient::new(
        App::new().routes(routes![ping]).observe(
            ObserveConfig::new()
                .health_check("database", || async { Err("secret db detail".to_owned()) }),
        ),
    );

    let ready = client.get("/readyz").send().await;
    assert_eq!(ready.status(), 503);
    let body = ready.json::<Value>();
    assert_eq!(body["status"], "unhealthy");
    assert_eq!(body["checks"]["database"]["status"], "unhealthy");
    assert!(body["checks"]["database"].get("detail").is_none());

    let detailed = TestClient::new(
        App::new().routes(routes![ping]).observe(
            ObserveConfig::new()
                .expose_check_details(true)
                .health_check("database", || async { Err("secret db detail".to_owned()) }),
        ),
    );
    let ready = detailed.get("/readyz").send().await;
    assert_eq!(ready.status(), 503);
    assert_eq!(
        ready.json::<Value>()["checks"]["database"]["detail"],
        "secret db detail"
    );
}

#[tokio::test]
async fn observe_paths_can_be_customized_and_disabled() {
    let client = TestClient::new(
        App::new().routes(routes![ping]).observe(
            ObserveConfig::new()
                .metrics_path("/internal/metrics")
                .liveness_path("/alive")
                .disable_readiness(),
        ),
    );
    assert_eq!(client.get("/internal/metrics").send().await.status(), 200);
    assert_eq!(client.get("/alive").send().await.status(), 200);
    assert_eq!(client.get("/metrics").send().await.status(), 404);
    assert_eq!(client.get("/readyz").send().await.status(), 404);
}
