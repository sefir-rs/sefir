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

#[cfg(feature = "otel")]
#[tokio::test]
async fn app_observe_with_otel_exports_metrics_and_spans_and_propagates_traceparent() {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    #[derive(Clone)]
    struct Collector(Arc<Mutex<Vec<(String, serde_json::Value)>>>);

    async fn collect(
        axum::extract::State(collector): axum::extract::State<Collector>,
        request: axum::extract::Request,
    ) -> http::StatusCode {
        let path = request.uri().path().to_owned();
        let bytes = axum::body::to_bytes(request.into_body(), 2 * 1024 * 1024)
            .await
            .expect("body");
        collector
            .0
            .lock()
            .expect("lock")
            .push((path, serde_json::from_slice(&bytes).expect("json")));
        http::StatusCode::OK
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind collector");
    let port = listener.local_addr().expect("addr").port();
    let collector = Collector(Arc::new(Mutex::new(Vec::new())));
    let collector_router = axum::Router::new()
        .route("/v1/metrics", axum::routing::post(collect))
        .route("/v1/traces", axum::routing::post(collect))
        .with_state(collector.clone());
    let collector_task = tokio::spawn(async move {
        let _ = axum::serve(listener, collector_router).await;
    });

    let config = ObserveConfig::new()
        .try_otel(
            OtelConfig::new(format!("http://127.0.0.1:{port}"))
                .service_name("facade-test")
                .export_interval(Duration::from_millis(30))
                .timeout(Duration::from_secs(1)),
        )
        .expect("valid otel config");
    let client = TestClient::new(App::new().routes(routes![ping]).observe(config));
    let response = client
        .get("/ping")
        .header(
            "traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        )
        .send()
        .await;
    assert_eq!(response.status(), 200);
    let traceparent = response
        .header("traceparent")
        .expect("response traceparent");
    assert!(traceparent.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"));

    let mut received = Vec::new();
    for _ in 0..100 {
        received = collector.0.lock().expect("lock").clone();
        if received.iter().any(|(path, _)| path == "/v1/metrics")
            && received.iter().any(|(path, _)| path == "/v1/traces")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    collector_task.abort();
    let metrics = received
        .iter()
        .find(|(path, _)| path == "/v1/metrics")
        .expect("metrics exported")
        .1
        .clone();
    assert_eq!(
        metrics["resourceMetrics"][0]["resource"]["attributes"][0]["value"]["stringValue"],
        "facade-test"
    );
    let traces = received
        .iter()
        .find(|(path, _)| path == "/v1/traces")
        .expect("traces exported")
        .1
        .clone();
    let span = &traces["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
    assert_eq!(span["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(span["parentSpanId"], "00f067aa0ba902b7");
}

#[test]
fn observe_config_production_issues_flag_debug_details_and_http_otel() {
    assert!(
        ObserveConfig::new()
            .expose_check_details(true)
            .production_issues()
            .iter()
            .any(|issue| issue.contains("expose_check_details"))
    );
    assert!(ObserveConfig::new().production_issues().is_empty());
    #[cfg(feature = "otel")]
    {
        let http = ObserveConfig::new()
            .try_otel(OtelConfig::new("http://collector.example:4318"))
            .expect("valid config");
        assert!(
            http.production_issues()
                .iter()
                .any(|issue| issue.contains("OTEL exporter endpoint is not HTTPS"))
        );
        let https = ObserveConfig::new()
            .try_otel(OtelConfig::new("https://collector.example:4318"))
            .expect("valid config");
        assert!(https.production_issues().is_empty());
    }
}
