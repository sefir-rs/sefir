//! End-to-end tests for the Secure API example.

use sefir::prelude::*;
use sefir::test::{TestClient, TestResponse};
use sefir_example_secure_api::app;
use serde_json::{Value, json};

const HOST: &str = "127.0.0.1:3000";

fn client() -> TestClient {
    TestClient::new(app())
}

struct Login {
    cookie: String,
    csrf: String,
    refresh: String,
}

fn cookie_pair(set_cookie: &str) -> String {
    set_cookie
        .split(';')
        .next()
        .expect("cookie pair")
        .to_owned()
}

async fn login(client: &TestClient, username: &str, password: &str) -> Login {
    let response = client
        .post("/auth/login")
        .header("host", HOST)
        .json(&json!({ "username": username, "password": password }))
        .send()
        .await;
    assert_eq!(response.status(), 200, "login failed: {}", response.text());
    let set_cookie = response
        .header("set-cookie")
        .expect("login sets a session cookie")
        .to_owned();
    let body = response.json::<Value>();
    Login {
        cookie: cookie_pair(&set_cookie),
        csrf: body["csrfToken"].as_str().expect("csrf").to_owned(),
        refresh: body["refreshToken"].as_str().expect("refresh").to_owned(),
    }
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
async fn login_failures_session_csrf_rbac_and_ownership_work_together() {
    let client = client();

    // Wrong password and unknown user are indistinguishable.
    let wrong = client
        .post("/auth/login")
        .header("host", HOST)
        .json(&json!({ "username": "alice", "password": "wrong" }))
        .send()
        .await;
    let unknown = client
        .post("/auth/login")
        .header("host", HOST)
        .json(&json!({ "username": "nobody", "password": "wrong" }))
        .send()
        .await;
    assert_problem(&wrong, 401, "unauthorized");
    assert_problem(&unknown, 401, "unauthorized");
    assert_eq!(
        wrong.json::<Value>()["detail"],
        unknown.json::<Value>()["detail"]
    );

    let alice_login = client
        .post("/auth/login")
        .header("host", HOST)
        .json(&json!({ "username": "alice", "password": "alice-demo-password" }))
        .send()
        .await;
    let set_cookie = alice_login
        .header("set-cookie")
        .expect("login sets cookie")
        .to_owned();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    assert!(set_cookie.contains("Path=/"));
    assert!(!set_cookie.contains("Secure"), "local-development cookie");
    assert!(!set_cookie.contains("Domain="));
    let alice = login(&client, "alice", "alice-demo-password").await;

    let me = client
        .get("/me")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .send()
        .await;
    assert_eq!(me.status(), 200);
    assert_eq!(me.json::<Value>()["subject"], "user-alice");
    assert_eq!(me.json::<Value>()["method"], "session");
    assert_eq!(me.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(me.header("x-ratelimit-limit"), Some("300"));

    // Missing credentials.
    let anonymous = client.get("/todos").header("host", HOST).send().await;
    assert_problem(&anonymous, 401, "unauthorized");

    // CSRF is required for session-authenticated unsafe methods.
    let no_csrf = client
        .post("/todos")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .json(&json!({ "title": "Buy milk" }))
        .send()
        .await;
    assert_problem(&no_csrf, 403, "csrf_failed");

    // Validation and blank-title handling.
    let empty_title = client
        .post("/todos")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .header(CSRF_HEADER, &alice.csrf)
        .json(&json!({ "title": "" }))
        .send()
        .await;
    assert_problem(&empty_title, 422, "validation_error");
    let blank_title = client
        .post("/todos")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .header(CSRF_HEADER, &alice.csrf)
        .json(&json!({ "title": "   " }))
        .send()
        .await;
    assert_problem(&blank_title, 422, "unprocessable_entity");

    let created = client
        .post("/todos")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .header(CSRF_HEADER, &alice.csrf)
        .json(&json!({ "title": "  Buy milk  " }))
        .send()
        .await;
    assert_eq!(created.status(), 201, "create failed: {}", created.text());
    let todo = created.json::<Value>();
    let todo_id = todo["id"].as_str().expect("todo id").to_owned();
    assert_eq!(todo["title"], "Buy milk");

    let alice_list = client
        .get("/todos")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .send()
        .await;
    assert_eq!(alice_list.json::<Vec<Value>>().len(), 1);

    // Bob cannot see or delete Alice's todo; the delete returns 404 to avoid
    // revealing that the id exists.
    let bob = login(&client, "bob", "bob-demo-password").await;
    let bob_list = client
        .get("/todos")
        .header("host", HOST)
        .header("cookie", &bob.cookie)
        .send()
        .await;
    assert!(bob_list.json::<Vec<Value>>().is_empty());
    let bob_delete = client
        .delete(&format!("/todos/{todo_id}"))
        .header("host", HOST)
        .header("cookie", &bob.cookie)
        .header(CSRF_HEADER, &bob.csrf)
        .send()
        .await;
    assert_problem(&bob_delete, 404, "not_found");

    // Viewer can read but cannot write.
    let viewer = login(&client, "viewer", "viewer-demo-password").await;
    let viewer_list = client
        .get("/todos")
        .header("host", HOST)
        .header("cookie", &viewer.cookie)
        .send()
        .await;
    assert_eq!(viewer_list.status(), 200);
    let viewer_create = client
        .post("/todos")
        .header("host", HOST)
        .header("cookie", &viewer.cookie)
        .header(CSRF_HEADER, &viewer.csrf)
        .json(&json!({ "title": "Not allowed" }))
        .send()
        .await;
    assert_problem(&viewer_create, 403, "forbidden");

    // Only admins may read the audit log.
    let alice_audit = client
        .get("/admin/audit")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .send()
        .await;
    assert_problem(&alice_audit, 403, "forbidden");

    let admin = login(&client, "admin", "admin-demo-password").await;
    let audit = client
        .get("/admin/audit")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .send()
        .await;
    assert_eq!(audit.status(), 200, "audit failed: {}", audit.text());
    let events = audit.json::<Vec<Value>>();
    let actions: Vec<&str> = events
        .iter()
        .filter_map(|event| event["action"].as_str())
        .collect();
    for expected in [
        "login_failed",
        "login_succeeded",
        "csrf_failed",
        "authentication_succeeded",
    ] {
        assert!(
            actions.contains(&expected),
            "missing audit action `{expected}` in {actions:?}"
        );
    }
    let serialized = serde_json::to_string(&events).expect("audit serializes");
    for secret in [
        alice.cookie.split_once('=').expect("cookie").1,
        alice.csrf.as_str(),
        alice.refresh.as_str(),
        "alice-demo-password",
    ] {
        assert!(
            !serialized.contains(secret),
            "audit output leaked a credential"
        );
    }

    // Alice can delete her own todo.
    let deleted = client
        .delete(&format!("/todos/{todo_id}"))
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .header(CSRF_HEADER, &alice.csrf)
        .send()
        .await;
    assert_eq!(deleted.status(), 204);
}

#[tokio::test]
async fn refresh_rotation_and_reuse_detection_revoke_the_family() {
    let client = client();
    let alice = login(&client, "alice", "alice-demo-password").await;

    let first_refresh = client
        .post("/auth/refresh")
        .header("host", HOST)
        .json(&json!({ "refreshToken": alice.refresh }))
        .send()
        .await;
    assert_eq!(
        first_refresh.status(),
        200,
        "refresh failed: {}",
        first_refresh.text()
    );
    let rotated_cookie = cookie_pair(first_refresh.header("set-cookie").expect("new cookie"));
    let rotated = first_refresh.json::<Value>();
    let new_refresh = rotated["refreshToken"]
        .as_str()
        .expect("new refresh")
        .to_owned();
    assert_ne!(new_refresh, alice.refresh);
    assert_ne!(rotated_cookie, alice.cookie);

    let me = client
        .get("/me")
        .header("host", HOST)
        .header("cookie", &rotated_cookie)
        .send()
        .await;
    assert_eq!(me.status(), 200);

    // Replaying the consumed refresh token is treated as theft and revokes the
    // whole family, including the currently valid descendant.
    let replay = client
        .post("/auth/refresh")
        .header("host", HOST)
        .json(&json!({ "refreshToken": alice.refresh }))
        .send()
        .await;
    assert_problem(&replay, 401, "session_expired");

    let descendant = client
        .post("/auth/refresh")
        .header("host", HOST)
        .json(&json!({ "refreshToken": new_refresh }))
        .send()
        .await;
    assert_problem(&descendant, 401, "session_expired");

    let garbage = client
        .post("/auth/refresh")
        .header("host", HOST)
        .json(&json!({ "refreshToken": "not-a-refresh-token" }))
        .send()
        .await;
    assert_problem(&garbage, 401, "session_expired");

    let admin = login(&client, "admin", "admin-demo-password").await;
    let audit = client
        .get("/admin/audit")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .send()
        .await;
    let events = audit.json::<Vec<Value>>();
    let actions: Vec<&str> = events
        .iter()
        .filter_map(|event| event["action"].as_str())
        .collect();
    assert!(actions.contains(&"refresh_rotated"), "{actions:?}");
    assert!(actions.contains(&"refresh_reuse_detected"), "{actions:?}");
    assert!(actions.contains(&"refresh_rejected"), "{actions:?}");
}

#[tokio::test]
async fn repeated_failures_lock_only_the_targeted_account() {
    let client = client();

    for _ in 0..5 {
        let failed = client
            .post("/auth/login")
            .header("host", HOST)
            .json(&json!({ "username": "alice", "password": "wrong-password" }))
            .send()
            .await;
        assert_problem(&failed, 401, "unauthorized");
    }

    // Even the correct password is rejected while the account is locked.
    let locked = client
        .post("/auth/login")
        .header("host", HOST)
        .json(&json!({ "username": "alice", "password": "alice-demo-password" }))
        .send()
        .await;
    assert_problem(&locked, 429, "login_throttled");

    // A different account is unaffected.
    let bob = login(&client, "bob", "bob-demo-password").await;
    assert!(bob.cookie.starts_with("sefir_session="));

    // Unknown usernames are throttled the same way (no enumeration signal
    // beyond generic failure behavior).
    for _ in 0..5 {
        let failed = client
            .post("/auth/login")
            .header("host", HOST)
            .json(&json!({ "username": "nobody", "password": "wrong-password" }))
            .send()
            .await;
        assert_problem(&failed, 401, "unauthorized");
    }
    let unknown_locked = client
        .post("/auth/login")
        .header("host", HOST)
        .json(&json!({ "username": "nobody", "password": "wrong-password" }))
        .send()
        .await;
    assert_problem(&unknown_locked, 429, "login_throttled");
}

#[tokio::test]
async fn logout_requires_csrf_and_invalidates_the_session_cookie() {
    let client = client();
    let alice = login(&client, "alice", "alice-demo-password").await;

    let without_csrf = client
        .post("/auth/logout")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .send()
        .await;
    assert_problem(&without_csrf, 403, "csrf_failed");

    let still_logged_in = client
        .get("/me")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .send()
        .await;
    assert_eq!(still_logged_in.status(), 200);

    let logout = client
        .post("/auth/logout")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .header(CSRF_HEADER, &alice.csrf)
        .send()
        .await;
    assert_eq!(logout.status(), 200, "logout failed: {}", logout.text());
    assert!(
        logout
            .header("set-cookie")
            .is_some_and(|cookie| cookie.contains("Max-Age=0"))
    );

    let after_logout = client
        .get("/me")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .send()
        .await;
    assert_problem(&after_logout, 401, "unauthorized");
}
