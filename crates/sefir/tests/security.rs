//! Integration tests for the security middleware, panic boundary, and body
//! limits through `App` and `TestClient`.

use std::net::SocketAddr;
use std::time::Duration;

use sefir::prelude::*;
use sefir::test::TestClient;
use serde_json::{Value, json};

#[get("/ping")]
async fn ping() -> Json<&'static str> {
    Json("pong")
}

#[post("/echo")]
async fn echo(Json(input): Json<Value>) -> Json<Value> {
    Json(json!({ "received": input }))
}

#[get("/whoami")]
async fn whoami(ClientIp(ip): ClientIp) -> Json<String> {
    Json(ip.to_string())
}

#[get("/whoami-optional")]
async fn whoami_optional(client: Option<ClientIp>) -> Json<Option<String>> {
    Json(client.map(|client| client.ip().to_string()))
}

#[get("/ip")]
async fn handler_ip(ClientIp(ip): ClientIp) -> Json<String> {
    Json(ip.to_string())
}

#[get("/panic")]
async fn panics() -> Json<&'static str> {
    panic!("super-secret panic payload postgres://admin:secret@db.internal/prod");
}

#[post("/small-limit", body_limit = 8)]
async fn small_limit(Json(input): Json<Value>) -> Json<Value> {
    Json(input)
}

#[post("/large-limit", body_limit = 64)]
async fn large_limit(Json(input): Json<Value>) -> Json<Value> {
    Json(input)
}

fn base_app() -> App {
    App::new().routes(routes![
        ping,
        echo,
        panics,
        small_limit,
        large_limit,
        whoami,
        whoami_optional
    ])
}

fn peer(last: u8) -> SocketAddr {
    SocketAddr::from(([203, 0, 113, last], 40000))
}

#[tokio::test]
async fn default_headers_request_ids_and_fallbacks_apply_together() {
    let client = TestClient::new(base_app());

    let ok = client.get("/ping").send().await;
    assert_eq!(ok.status(), 200);
    assert_eq!(ok.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(ok.header("x-frame-options"), Some("DENY"));
    assert_eq!(ok.header("referrer-policy"), Some("no-referrer"));
    assert_eq!(
        ok.header("content-security-policy"),
        Some("frame-ancestors 'none'")
    );
    assert_eq!(
        ok.header("cross-origin-resource-policy"),
        Some("same-origin")
    );
    assert!(ok.header("x-request-id").is_some());

    let missing = client.get("/missing").send().await;
    assert_eq!(missing.status(), 404);
    assert_eq!(
        missing.header("content-type"),
        Some("application/problem+json")
    );
    assert_eq!(missing.header("x-content-type-options"), Some("nosniff"));
    assert!(missing.header("x-request-id").is_some());
}

#[tokio::test]
async fn panics_return_sanitized_problem_details_with_security_headers() {
    let client = TestClient::new(base_app());

    let response = client.get("/panic").send().await;
    assert_eq!(response.status(), 500);
    assert_eq!(
        response.header("content-type"),
        Some("application/problem+json")
    );
    assert_eq!(response.header("x-content-type-options"), Some("nosniff"));
    assert!(response.header("x-request-id").is_some());

    let body = response.text();
    assert!(!body.contains("super-secret"));
    assert!(!body.contains("postgres"));
    assert!(!body.contains("db.internal"));
    let problem = serde_json::from_str::<Value>(&body).expect("problem JSON");
    assert_eq!(problem["code"], "internal_error");
    assert_eq!(problem["detail"], "An unexpected error occurred.");
}

#[tokio::test]
async fn security_builder_configures_hosts_rate_limit_and_headers() {
    let security = Security::new()
        .allowed_hosts(["api.example.com"])
        .rate_limit(RateLimit::new(2, Duration::from_secs(60)));
    let client = TestClient::new(base_app().security(security));

    // Host validation rejects before consuming a rate-limit token.
    let wrong_host = client
        .get("/ping")
        .header("host", "evil.example.net")
        .send()
        .await;
    assert_eq!(wrong_host.status(), 400);
    assert_eq!(wrong_host.json::<Value>()["code"], "invalid_host");
    assert_eq!(wrong_host.header("x-frame-options"), Some("DENY"));

    let first = client
        .get("/ping")
        .header("host", "api.example.com")
        .send()
        .await;
    assert_eq!(first.status(), 200);
    assert_eq!(first.header("x-ratelimit-limit"), Some("2"));
    assert_eq!(first.header("x-ratelimit-remaining"), Some("1"));

    let second = client
        .post("/echo")
        .header("host", "api.example.com")
        .json(&json!({ "message": "hi" }))
        .send()
        .await;
    assert_eq!(second.status(), 200);
    assert_eq!(second.header("x-ratelimit-remaining"), Some("0"));

    let third = client
        .get("/ping")
        .header("host", "api.example.com")
        .send()
        .await;
    assert_eq!(third.status(), 429);
    assert_eq!(third.header("x-content-type-options"), Some("nosniff"));
    assert!(third.header("retry-after").is_some());
    assert_eq!(third.json::<Value>()["code"], "rate_limited");
}

#[tokio::test]
async fn rate_limits_are_separate_for_different_peer_addresses() {
    let security = Security::new().rate_limit(RateLimit::new(1, Duration::from_secs(60)));
    let client = TestClient::new(base_app().security(security));

    let first = client.get("/ping").peer_addr(peer(1)).send().await;
    assert_eq!(first.status(), 200);

    let repeated = client.get("/ping").peer_addr(peer(1)).send().await;
    assert_eq!(repeated.status(), 429);

    let other_peer = client.get("/ping").peer_addr(peer(2)).send().await;
    assert_eq!(other_peer.status(), 200);

    // A spoofed forwarding header does not create a new bucket.
    let spoofed = client
        .get("/ping")
        .peer_addr(peer(1))
        .header("x-forwarded-for", "198.51.100.77")
        .send()
        .await;
    assert_eq!(spoofed.status(), 429);
}

#[tokio::test]
async fn route_body_limit_overrides_the_global_limit() {
    let client = TestClient::new(base_app().security(Security::new().max_body_bytes(32)));
    let medium = json!({ "data": "123456789012345678901234567890" });
    let medium_len = serde_json::to_vec(&medium).expect("serializes").len();
    assert!(medium_len > 32 && medium_len < 64);

    // The default route uses the global 32-byte limit.
    let default = client.post("/echo").json(&medium).send().await;
    assert_eq!(default.status(), 413);
    assert_eq!(default.json::<Value>()["code"], "payload_too_large");

    // The route-level limit can be higher than the global limit.
    let large = client.post("/large-limit").json(&medium).send().await;
    assert_eq!(large.status(), 200);

    // ...or stricter.
    let tiny = client
        .post("/small-limit")
        .json(&json!({ "a": 1 }))
        .send()
        .await;
    assert_eq!(tiny.status(), 200);
    let strict = client
        .post("/small-limit")
        .json(&json!({ "data": 1 }))
        .send()
        .await;
    assert_eq!(strict.status(), 413);
    assert_eq!(strict.json::<Value>()["code"], "payload_too_large");
}

#[tokio::test]
async fn cors_preflight_and_actual_requests_work_through_app() {
    let cors = Cors::new()
        .allow_origin("https://app.example.com")
        .allow_methods(["GET", "POST"])
        .allow_headers(["content-type"]);
    let client = TestClient::new(base_app().security(Security::new().cors(cors)));

    let preflight = client
        .options("/echo")
        .header("origin", "https://app.example.com")
        .header("access-control-request-method", "POST")
        .header("access-control-request-headers", "content-type")
        .send()
        .await;
    assert_eq!(preflight.status(), 204);
    assert_eq!(
        preflight.header("access-control-allow-origin"),
        Some("https://app.example.com")
    );
    assert_eq!(
        preflight.header("access-control-allow-methods"),
        Some("GET, POST")
    );
    assert_eq!(
        preflight.header("access-control-allow-headers"),
        Some("content-type")
    );
    assert!(preflight.header("x-request-id").is_some());
    assert_eq!(preflight.header("x-content-type-options"), Some("nosniff"));

    let actual = client
        .post("/echo")
        .header("origin", "https://app.example.com")
        .json(&json!({}))
        .send()
        .await;
    assert_eq!(actual.status(), 200);
    assert_eq!(
        actual.header("access-control-allow-origin"),
        Some("https://app.example.com")
    );
    assert_eq!(actual.header("vary"), Some("Origin"));

    let denied = client
        .options("/echo")
        .header("origin", "https://evil.example.net")
        .header("access-control-request-method", "POST")
        .send()
        .await;
    assert_eq!(denied.status(), 403);
    assert_eq!(denied.json::<Value>()["code"], "cors_origin_denied");
    assert_eq!(denied.header("x-content-type-options"), Some("nosniff"));
}

fn production_security() -> Security {
    Security::new()
        .allowed_hosts(["api.example.com"])
        .headers(HeaderPolicy {
            hsts: Some(Hsts::new(Duration::from_secs(365 * 24 * 60 * 60))),
            ..HeaderPolicy::default()
        })
        .assume_https(true)
        .rate_limit(RateLimit::new(120, Duration::from_secs(60)))
}

#[test]
fn production_preflight_requires_hardened_security_and_no_docs() {
    let default_app = base_app();
    let issues = default_app.production_issues();
    assert_eq!(issues.len(), 4, "{issues:?}");
    for expected in ["allowed_hosts", "rate limiting", "HSTS", "HTTPS detection"] {
        assert!(
            issues.iter().any(|issue| issue.contains(expected)),
            "missing `{expected}` issue in {issues:?}"
        );
    }
    let error = default_app
        .validate_production()
        .expect_err("default app is not production-ready");
    assert!(
        error
            .to_string()
            .contains("refusing production configuration")
    );
    assert!(error.to_string().contains("allowed_hosts"));
    assert_eq!(error.issues().len(), 4);

    let hardened = base_app().security(production_security());
    assert!(
        hardened.production_issues().is_empty(),
        "{:?}",
        hardened.production_issues()
    );
    assert!(hardened.validate_production().is_ok());

    // A trusted-proxy TLS setup is also accepted as HTTPS detection.
    let behind_proxy = production_security()
        .assume_https(false)
        .trusted_proxies(["127.0.0.1/32"]);
    assert!(
        base_app()
            .security(behind_proxy)
            .production_issues()
            .is_empty()
    );

    let no_timeout = base_app().security(production_security().disable_request_timeout());
    let issues = no_timeout.production_issues();
    assert_eq!(issues.len(), 1);
    assert!(issues[0].contains("request timeout"));

    let no_rate_limit = base_app().security(
        Security::new()
            .allowed_hosts(["api.example.com"])
            .headers(HeaderPolicy {
                hsts: Some(Hsts::new(Duration::from_secs(31_536_000))),
                ..HeaderPolicy::default()
            })
            .assume_https(true),
    );
    let issues = no_rate_limit.production_issues();
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert!(issues[0].contains("rate limiting"));

    let no_headers = base_app().security(
        Security::new()
            .allowed_hosts(["api.example.com"])
            .headers(HeaderPolicy {
                content_security_policy: None,
                x_content_type_options: None,
                hsts: None,
                ..HeaderPolicy::default()
            })
            .assume_https(true)
            .rate_limit(RateLimit::new(120, Duration::from_secs(60))),
    );
    let issues = no_headers.production_issues();
    assert_eq!(issues.len(), 3, "{issues:?}");
    assert!(
        issues
            .iter()
            .any(|issue| issue.contains("Content-Security-Policy"))
    );
    assert!(
        issues
            .iter()
            .any(|issue| issue.contains("X-Content-Type-Options"))
    );
    assert!(issues.iter().any(|issue| issue.contains("HSTS")));

    let zero_hsts = base_app().security(
        Security::new()
            .allowed_hosts(["api.example.com"])
            .headers(HeaderPolicy {
                hsts: Some(Hsts::new(Duration::ZERO)),
                ..HeaderPolicy::default()
            })
            .assume_https(true)
            .rate_limit(RateLimit::new(120, Duration::from_secs(60))),
    );
    assert!(
        zero_hsts
            .production_issues()
            .iter()
            .any(|issue| issue.contains("HSTS"))
    );

    let no_https_detection = base_app().security(production_security().assume_https(false));
    let issues = no_https_detection.production_issues();
    assert_eq!(issues.len(), 1);
    assert!(issues[0].contains("HTTPS detection"));

    #[cfg(all(feature = "openapi", feature = "docs"))]
    {
        let with_docs = base_app()
            .security(production_security())
            .openapi("Production Test", "1.0.0")
            .docs("/docs");
        let issues = with_docs.production_issues();
        assert_eq!(issues.len(), 1);
        assert!(issues[0].contains("docs"));
        assert!(with_docs.validate_production().is_err());
    }
}

#[tokio::test]
async fn body_limit_from_security_config_is_enforced() {
    let client = TestClient::new(base_app().security(Security::new().max_body_bytes(16)));

    let small = client.post("/echo").json(&json!({})).send().await;
    assert_eq!(small.status(), 200);

    let large = client
        .post("/echo")
        .json(&json!({ "message": "this body is definitely longer than sixteen bytes" }))
        .send()
        .await;
    assert_eq!(large.status(), 413);
    assert_eq!(
        large.header("content-type"),
        Some("application/problem+json")
    );
    assert_eq!(large.json::<Value>()["code"], "payload_too_large");
    assert_eq!(large.header("x-content-type-options"), Some("nosniff"));
}

#[tokio::test]
async fn client_ip_extractor_uses_forwarded_header_only_from_trusted_proxies() {
    let proxy = SocketAddr::from(([10, 0, 0, 5], 40000));
    let direct = TestClient::new(App::new().routes(routes![handler_ip, whoami_optional]));

    let untrusted = direct
        .get("/ip")
        .peer_addr(peer(9))
        .header("forwarded", "for=198.51.100.10;proto=https")
        .header("x-forwarded-for", "198.51.100.11")
        .send()
        .await;
    assert_eq!(untrusted.status(), 200);
    assert_eq!(untrusted.json::<String>(), "203.0.113.9");

    let trusted = TestClient::new(
        App::new()
            .security(Security::new().trusted_proxies(["10.0.0.0/8"]))
            .routes(routes![handler_ip]),
    );
    let via_forwarded = trusted
        .get("/ip")
        .peer_addr(proxy)
        .header(
            "forwarded",
            "for=1.2.3.4, for=\"[2001:db8::5]:4711\";proto=https, for=10.0.0.4;proto=https",
        )
        .send()
        .await;
    assert_eq!(via_forwarded.status(), 200);
    assert_eq!(via_forwarded.json::<String>(), "2001:db8::5");

    let malformed = trusted
        .get("/ip")
        .peer_addr(proxy)
        .header("forwarded", "for=not-an-ip")
        .send()
        .await;
    assert_eq!(malformed.json::<String>(), "10.0.0.5");

    let optional_without_peer = direct.get("/whoami-optional").send().await;
    assert_eq!(optional_without_peer.status(), 200);
    assert_eq!(optional_without_peer.json::<Option<String>>(), None);

    let with_peer = direct
        .get("/whoami-optional")
        .peer_addr(peer(7))
        .send()
        .await;
    assert_eq!(
        with_peer.json::<Option<String>>(),
        Some("203.0.113.7".to_owned())
    );
}

#[cfg(feature = "auth")]
#[test]
fn production_preflight_reports_insecure_auth_configuration() {
    use sefir::MemoryAuditSink;
    use std::sync::Arc;

    let insecure = AuthService::new().with_sessions(
        SessionManager::in_memory(SessionConfig::for_local_development()).expect("session config"),
    );
    let app = base_app().security(production_security()).auth(insecure);
    let issues = app.production_issues();
    assert!(
        issues
            .iter()
            .any(|issue| issue.contains("not marked Secure")),
        "{issues:?}"
    );
    assert!(
        issues.iter().any(|issue| issue.contains("__Host-")),
        "{issues:?}"
    );
    assert!(
        issues.iter().any(|issue| issue.contains("audit sink")),
        "{issues:?}"
    );
    assert!(app.validate_production().is_err());

    let hardened = AuthService::new()
        .with_sessions(SessionManager::in_memory(SessionConfig::default()).expect("session config"))
        .with_audit_sink(Arc::new(MemoryAuditSink::new()));
    let app = base_app().security(production_security()).auth(hardened);
    assert!(
        app.production_issues().is_empty(),
        "{:?}",
        app.production_issues()
    );
    assert!(app.validate_production().is_ok());
}

#[test]
fn debug_settings_are_refused_by_production_preflight() {
    let settings = DebugSettings {
        echo_internal_errors: true,
        log_request_bodies: true,
        expose_database_errors: true,
        allow_insecure_transport: true,
    };
    let app = base_app()
        .security(production_security())
        .debug_settings(settings);
    let issues = app.production_issues();
    assert_eq!(
        issues
            .iter()
            .filter(|issue| issue.contains("debug setting"))
            .count(),
        4,
        "{issues:?}"
    );
    assert!(app.validate_production().is_err());
    let clean = base_app().security(production_security());
    assert!(clean.validate_production().is_ok());
}
