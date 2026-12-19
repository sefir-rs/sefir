//! End-to-end tests for sessions, CSRF, JWT, API keys, and authorization.
#![cfg(feature = "auth")]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::SigningKey;
use http::{HeaderMap, HeaderValue, header};
use sefir::prelude::*;
use sefir::test::{TestClient, TestResponse};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Debug, Deserialize, Schema)]
struct LoginInput {
    username: String,
    password: String,
}

#[derive(Clone)]
struct UserRecord {
    subject: String,
    password_hash: String,
    roles: Vec<String>,
    scopes: Vec<String>,
}

#[derive(Clone)]
struct LoginState {
    users: Arc<HashMap<String, UserRecord>>,
    hasher: PasswordHasher,
    sessions: SessionManager,
}

fn set_cookie_headers(cookie: &str) -> ApiResult<HeaderMap> {
    let mut headers = HeaderMap::new();
    let value = HeaderValue::from_str(cookie).map_err(ApiError::internal_from)?;
    headers.insert(header::SET_COOKIE, value);
    Ok(headers)
}

#[post("/login", tag = "auth")]
async fn login_handler(
    State(state): State<LoginState>,
    Json(input): Json<LoginInput>,
) -> ApiResult<(HeaderMap, Json<Value>)> {
    let record = state.users.get(&input.username);
    let password_hash = record.map(|user| user.password_hash.as_str());
    let valid = state.hasher.verify_or_dummy(&input.password, password_hash);
    let Some(user) = record.filter(|_| valid) else {
        return Err(ApiError::unauthorized("Invalid username or password."));
    };

    let issued = state
        .sessions
        .create(&user.subject, user.roles.clone(), user.scopes.clone())
        .await
        .map_err(ApiError::internal_from)?;
    let cookie = state
        .sessions
        .set_cookie_header(&issued.session_token)
        .map_err(ApiError::internal_from)?;
    Ok((
        set_cookie_headers(&cookie)?,
        Json(json!({
            "subject": user.subject,
            "csrfToken": issued.csrf_token,
        })),
    ))
}

#[post("/logout", tag = "auth")]
async fn logout(
    _user: AuthUser,
    State(sessions): State<SessionManager>,
    headers: HeaderMap,
) -> ApiResult<(HeaderMap, Json<Value>)> {
    if let Some(token) = sessions.extract_token(&headers) {
        sessions
            .revoke(&token)
            .await
            .map_err(ApiError::internal_from)?;
    }
    Ok((
        set_cookie_headers(&sessions.clear_cookie_header())?,
        Json(json!({ "ok": true })),
    ))
}

#[get("/me", tag = "auth")]
async fn me(user: AuthUser) -> Json<Value> {
    let context = user.context();
    Json(json!({
        "subject": context.subject,
        "method": context.method.as_str(),
        "roles": context.roles,
        "scopes": context.scopes,
        "hasSession": context.session_id.is_some(),
    }))
}

#[post("/items", tag = "items")]
async fn create_item(user: AuthUser, State(rbac): State<Rbac>) -> ApiResult<Json<Value>> {
    user.require_permission(&rbac, "items:write")?;
    Ok(Json(json!({ "owner": user.subject(), "created": true })))
}

#[delete("/items/{id}", tag = "items")]
async fn delete_item(
    user: AuthUser,
    Path(id): Path<String>,
    State(rbac): State<Rbac>,
) -> ApiResult<Json<Value>> {
    user.require_permission(&rbac, "items:write")?;
    // The example policy says user-a owns every item in this test.
    user.require_subject("user-a")?;
    Ok(Json(json!({ "deleted": id })))
}

#[get("/admin", tag = "admin")]
async fn admin_only(user: AuthUser) -> ApiResult<Json<Value>> {
    user.require_role("admin")?;
    Ok(Json(json!({ "ok": true })))
}

#[get("/optional", tag = "auth")]
async fn optional(user: OptionalAuthUser) -> Json<Value> {
    Json(json!({
        "subject": user.context().map(|context| context.subject.clone()),
    }))
}

#[post("/optional-write", tag = "auth")]
async fn optional_write(_user: OptionalAuthUser) -> Json<Value> {
    Json(json!({ "ok": true }))
}

fn jwt_key(seed: u8) -> (EncodingKey, String) {
    let seed_bytes = [seed; 32];
    let signing = SigningKey::from_bytes(&seed_bytes);
    let public = signing.verifying_key().to_bytes();
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(&seed_bytes);
    let encoding_key = EncodingKey::from_ed_der(&der);
    let jwk = json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "x": URL_SAFE_NO_PAD.encode(public),
        "kid": "test-key-7",
        "alg": "EdDSA",
        "use": "sig"
    });
    (encoding_key, jwk.to_string())
}

struct Fixture {
    client: TestClient,
    issuer: JwtIssuer,
    admin_key: String,
    member_key: String,
    audit: Arc<MemoryAuditSink>,
}

async fn fixture() -> Fixture {
    let hasher = PasswordHasher::default();
    let mut users = HashMap::new();
    for (username, subject, password, roles) in [
        ("alice", "user-a", "alice-password", vec!["member"]),
        ("bob", "user-b", "bob-password", vec!["member"]),
        ("root", "admin-1", "root-password", vec!["admin"]),
    ] {
        users.insert(
            username.to_owned(),
            UserRecord {
                subject: subject.to_owned(),
                password_hash: hasher.hash_password(password).expect("hash"),
                roles: roles.into_iter().map(str::to_owned).collect(),
                scopes: Vec::new(),
            },
        );
    }

    let sessions =
        SessionManager::in_memory(SessionConfig::for_local_development()).expect("session config");
    let api_keys = ApiKeyManager::in_memory();
    let admin_key = api_keys
        .issue("service-admin", vec!["admin".to_owned()], vec![])
        .await
        .expect("admin key")
        .key;
    let member_key = api_keys
        .issue("service-member", vec!["member".to_owned()], vec![])
        .await
        .expect("member key")
        .key;

    let (encoding_key, jwk) = jwt_key(7);
    let verifier = JwtVerifier::from_jwks(
        JwtConfig::new("https://issuer.test", "sefir-tests")
            .allowed_algorithms([JwtAlgorithm::EdDSA]),
        &format!("{{\"keys\":[{jwk}]}}"),
    )
    .expect("verifier");
    let issuer = JwtIssuer::new(
        JwtIssuerConfig::new(
            JwtAlgorithm::EdDSA,
            "test-key-7",
            "https://issuer.test",
            "sefir-tests",
            Duration::from_secs(300),
        ),
        encoding_key,
    )
    .expect("issuer");

    let audit = Arc::new(MemoryAuditSink::new());
    let auth = AuthService::new()
        .with_sessions(sessions.clone())
        .with_api_keys(api_keys)
        .with_jwt(verifier)
        .with_audit_sink(audit.clone());
    let rbac = Rbac::new()
        .grant("member", "items:write")
        .grant("admin", "items:write")
        .grant("admin", "admin:access");

    let session_state = sessions.clone();
    let app = App::new()
        .state(LoginState {
            users: Arc::new(users),
            hasher,
            sessions,
        })
        .state(session_state)
        .state(rbac)
        .auth(auth)
        .routes(routes![
            login_handler,
            logout,
            me,
            create_item,
            delete_item,
            admin_only,
            optional,
            optional_write,
        ]);

    Fixture {
        client: TestClient::new(app),
        issuer,
        admin_key,
        member_key,
        audit,
    }
}

async fn login(client: &TestClient, username: &str, password: &str) -> (String, String) {
    let response = client
        .post("/login")
        .json(&json!({ "username": username, "password": password }))
        .send()
        .await;
    assert_eq!(response.status(), 200, "login failed: {}", response.text());
    let set_cookie = response
        .header("set-cookie")
        .expect("login sets a cookie")
        .to_owned();
    let csrf = response.json::<Value>()["csrfToken"]
        .as_str()
        .expect("login returns csrf token")
        .to_owned();
    (cookie_pair(&set_cookie), csrf)
}

fn cookie_pair(set_cookie: &str) -> String {
    set_cookie
        .split(';')
        .next()
        .expect("cookie pair")
        .to_owned()
}

fn assert_problem(response: &TestResponse, status: u16, code: &str) {
    assert_eq!(response.status(), status, "body: {}", response.text());
    assert_eq!(
        response.header("content-type"),
        Some("application/problem+json")
    );
    assert_eq!(response.json::<Value>()["code"], code);
}

#[tokio::test]
async fn authentication_events_are_audited_without_credentials() {
    let fixture = fixture().await;
    let (cookie, csrf) = login(&fixture.client, "alice", "alice-password").await;
    let session_token = cookie.split_once('=').expect("cookie pair").1.to_owned();

    let me = fixture
        .client
        .get("/me")
        .header("cookie", &cookie)
        .send()
        .await;
    assert_eq!(me.status(), 200);

    let missing_csrf = fixture
        .client
        .post("/items")
        .header("cookie", &cookie)
        .json(&json!({}))
        .send()
        .await;
    assert_eq!(missing_csrf.status(), 403);

    let bad_bearer = fixture.client.get("/me").bearer("bad-token").send().await;
    assert_eq!(bad_bearer.status(), 401);

    let api = fixture
        .client
        .get("/me")
        .bearer(&fixture.admin_key)
        .send()
        .await;
    assert_eq!(api.status(), 200);

    let events = fixture.audit.events();
    assert_eq!(events.len(), 4, "events: {events:?}");

    assert_eq!(events[0].action, AuditAction::AuthenticationSucceeded);
    assert_eq!(events[0].outcome, AuditOutcome::Success);
    assert_eq!(events[0].subject.as_deref(), Some("user-a"));
    assert_eq!(events[0].method, Some(AuthMethod::Session));

    assert_eq!(events[1].action, AuditAction::CsrfFailed);
    assert_eq!(events[1].outcome, AuditOutcome::Denied);
    assert_eq!(events[1].subject.as_deref(), Some("user-a"));
    assert_eq!(
        events[1].reason.as_deref(),
        Some("csrf_token_missing_or_invalid")
    );

    assert_eq!(events[2].action, AuditAction::AuthenticationFailed);
    assert_eq!(events[2].outcome, AuditOutcome::Failure);
    assert_eq!(events[2].method, Some(AuthMethod::Jwt));
    assert_eq!(events[2].reason.as_deref(), Some("invalid_jwt"));

    assert_eq!(events[3].action, AuditAction::AuthenticationSucceeded);
    assert_eq!(events[3].method, Some(AuthMethod::ApiKey));
    assert_eq!(events[3].subject.as_deref(), Some("service-admin"));

    // Serialized audit output must never contain raw session/CSRF/API-key
    // material or authorization headers.
    let serialized = serde_json::to_string(&events).expect("events serialize");
    assert!(!serialized.contains(&session_token));
    assert!(!serialized.contains(&csrf));
    assert!(!serialized.contains(&fixture.admin_key));
    assert!(!serialized.contains("Bearer"));
    assert!(!serialized.contains("alice-password"));
}

#[tokio::test]
async fn login_failures_are_generic_and_sessions_work_for_safe_requests() {
    let fixture = fixture().await;

    let wrong_password = fixture
        .client
        .post("/login")
        .json(&json!({ "username": "alice", "password": "wrong" }))
        .send()
        .await;
    let unknown_user = fixture
        .client
        .post("/login")
        .json(&json!({ "username": "nobody", "password": "wrong" }))
        .send()
        .await;
    assert_problem(&wrong_password, 401, "unauthorized");
    assert_problem(&unknown_user, 401, "unauthorized");
    assert_eq!(
        wrong_password.json::<Value>()["detail"],
        unknown_user.json::<Value>()["detail"],
        "user enumeration must not be possible through error messages"
    );

    let (cookie, _csrf) = login(&fixture.client, "alice", "alice-password").await;
    assert!(cookie.starts_with("sefir_session="));

    let me = fixture
        .client
        .get("/me")
        .header("cookie", &cookie)
        .send()
        .await;
    assert_eq!(me.status(), 200);
    let body = me.json::<Value>();
    assert_eq!(body["subject"], "user-a");
    assert_eq!(body["method"], "session");
    assert_eq!(body["hasSession"], true);

    let anonymous = fixture.client.get("/me").send().await;
    assert_problem(&anonymous, 401, "unauthorized");

    let garbage = fixture
        .client
        .get("/me")
        .header("cookie", "sefir_session=not-a-real-token")
        .send()
        .await;
    assert_problem(&garbage, 401, "unauthorized");
}

#[tokio::test]
async fn session_unsafe_requests_require_the_bound_csrf_token() {
    let fixture = fixture().await;
    let (alice_cookie, alice_csrf) = login(&fixture.client, "alice", "alice-password").await;
    let (_bob_cookie, bob_csrf) = login(&fixture.client, "bob", "bob-password").await;

    let missing = fixture
        .client
        .post("/items")
        .header("cookie", &alice_cookie)
        .json(&json!({}))
        .send()
        .await;
    assert_problem(&missing, 403, "csrf_failed");

    let wrong = fixture
        .client
        .post("/items")
        .header("cookie", &alice_cookie)
        .header(CSRF_HEADER, &bob_csrf)
        .json(&json!({}))
        .send()
        .await;
    assert_problem(&wrong, 403, "csrf_failed");

    let created = fixture
        .client
        .post("/items")
        .header("cookie", &alice_cookie)
        .header(CSRF_HEADER, &alice_csrf)
        .json(&json!({}))
        .send()
        .await;
    assert_eq!(created.status(), 200);
    assert_eq!(created.json::<Value>()["owner"], "user-a");

    // Safe methods do not need the CSRF token.
    let admin_denied = fixture
        .client
        .get("/admin")
        .header("cookie", &alice_cookie)
        .send()
        .await;
    assert_problem(&admin_denied, 403, "forbidden");
}

#[tokio::test]
async fn jwt_and_api_keys_authenticate_without_csrf_and_enforce_rbac() {
    let fixture = fixture().await;
    let admin_jwt = fixture
        .issuer
        .issue("admin-jwt", &["admin"], &[])
        .expect("jwt");
    let member_jwt = fixture
        .issuer
        .issue("member-jwt", &["member"], &[])
        .expect("jwt");

    let admin = fixture.client.get("/admin").bearer(&admin_jwt).send().await;
    assert_eq!(admin.status(), 200);

    let jwt_me = fixture.client.get("/me").bearer(&member_jwt).send().await;
    assert_eq!(jwt_me.json::<Value>()["method"], "jwt");

    let created = fixture
        .client
        .post("/items")
        .bearer(&member_jwt)
        .json(&json!({}))
        .send()
        .await;
    assert_eq!(created.status(), 200, "JWT needs no CSRF token");
    assert_eq!(created.json::<Value>()["owner"], "member-jwt");

    let member_admin = fixture
        .client
        .get("/admin")
        .bearer(&member_jwt)
        .send()
        .await;
    assert_problem(&member_admin, 403, "forbidden");

    let api_admin = fixture
        .client
        .get("/admin")
        .bearer(&fixture.admin_key)
        .send()
        .await;
    assert_eq!(api_admin.status(), 200);

    let api_me = fixture
        .client
        .get("/me")
        .bearer(&fixture.member_key)
        .send()
        .await;
    assert_eq!(api_me.json::<Value>()["method"], "api_key");

    let api_member_admin = fixture
        .client
        .get("/admin")
        .bearer(&fixture.member_key)
        .send()
        .await;
    assert_problem(&api_member_admin, 403, "forbidden");

    // An invalid Authorization header is authoritative: it must not fall back
    // to a valid session cookie.
    let (cookie, _csrf) = login(&fixture.client, "alice", "alice-password").await;
    let invalid_bearer = fixture
        .client
        .get("/me")
        .header("cookie", &cookie)
        .bearer("not-a-valid-token")
        .send()
        .await;
    assert_problem(&invalid_bearer, 401, "unauthorized");

    let malformed = fixture
        .client
        .get("/me")
        .header("authorization", "Basic dXNlcjpwYXNz")
        .send()
        .await;
    assert_problem(&malformed, 401, "unauthorized");
}

#[tokio::test]
async fn ownership_checks_logout_and_optional_auth_behave_strictly() {
    let fixture = fixture().await;
    let (alice_cookie, alice_csrf) = login(&fixture.client, "alice", "alice-password").await;
    let (bob_cookie, bob_csrf) = login(&fixture.client, "bob", "bob-password").await;

    let bob_delete = fixture
        .client
        .delete("/items/1")
        .header("cookie", &bob_cookie)
        .header(CSRF_HEADER, &bob_csrf)
        .send()
        .await;
    assert_problem(&bob_delete, 403, "forbidden");

    let alice_delete = fixture
        .client
        .delete("/items/1")
        .header("cookie", &alice_cookie)
        .header(CSRF_HEADER, &alice_csrf)
        .send()
        .await;
    assert_eq!(alice_delete.status(), 200);
    assert_eq!(alice_delete.json::<Value>()["deleted"], "1");

    // Logout requires a valid CSRF token; the session stays alive on failure.
    let bad_logout = fixture
        .client
        .post("/logout")
        .header("cookie", &bob_cookie)
        .send()
        .await;
    assert_problem(&bad_logout, 403, "csrf_failed");
    let still_me = fixture
        .client
        .get("/me")
        .header("cookie", &bob_cookie)
        .send()
        .await;
    assert_eq!(still_me.status(), 200);

    let logout = fixture
        .client
        .post("/logout")
        .header("cookie", &bob_cookie)
        .header(CSRF_HEADER, &bob_csrf)
        .send()
        .await;
    assert_eq!(logout.status(), 200, "logout failed: {}", logout.text());
    assert!(
        logout
            .header("set-cookie")
            .is_some_and(|cookie| cookie.contains("Max-Age=0"))
    );
    let after_logout = fixture
        .client
        .get("/me")
        .header("cookie", &bob_cookie)
        .send()
        .await;
    assert_problem(&after_logout, 401, "unauthorized");

    // Optional authentication: missing credentials are allowed, invalid ones
    // are rejected, and a session on an unsafe method still needs CSRF.
    let anon = fixture.client.get("/optional").send().await;
    assert_eq!(anon.status(), 200);
    assert_eq!(anon.json::<Value>()["subject"], Value::Null);

    let jwt = fixture
        .issuer
        .issue("user-a", &["member"], &[])
        .expect("jwt");
    let authenticated = fixture.client.get("/optional").bearer(&jwt).send().await;
    assert_eq!(authenticated.json::<Value>()["subject"], "user-a");

    let bad_token = fixture
        .client
        .get("/optional")
        .bearer("bad-token")
        .send()
        .await;
    assert_problem(&bad_token, 401, "unauthorized");

    let optional_csrf = fixture
        .client
        .post("/optional-write")
        .header("cookie", &alice_cookie)
        .json(&json!({}))
        .send()
        .await;
    assert_problem(&optional_csrf, 403, "csrf_failed");

    let optional_ok = fixture
        .client
        .post("/optional-write")
        .header("cookie", &alice_cookie)
        .header(CSRF_HEADER, &alice_csrf)
        .json(&json!({}))
        .send()
        .await;
    assert_eq!(optional_ok.status(), 200);
}
