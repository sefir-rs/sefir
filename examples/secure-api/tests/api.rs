//! End-to-end tests for the Secure API example.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::time::SystemTime;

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

    // Rotation replaced the old session, so the pre-rotation cookie is dead.
    let old_session = client
        .get("/me")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .send()
        .await;
    assert_problem(&old_session, 401, "unauthorized");

    // Replaying the consumed refresh token is treated as theft and revokes the
    // whole family, including the currently valid descendant and its session.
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

    let rotated_session = client
        .get("/me")
        .header("host", HOST)
        .header("cookie", &rotated_cookie)
        .send()
        .await;
    assert_problem(&rotated_session, 401, "unauthorized");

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
async fn mfa_enrollment_login_challenge_totp_and_recovery_codes() {
    let client = client();
    let alice = login(&client, "alice", "alice-demo-password").await;

    // Enrollment requires the authenticated session + CSRF and returns the
    // secret, otpauth URL, and recovery codes exactly once.
    let no_csrf = client
        .post("/auth/mfa/enroll")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .send()
        .await;
    assert_problem(&no_csrf, 403, "csrf_failed");

    // Enrollment requires a fresh re-authentication as well as CSRF.
    let unconfirmed = client
        .post("/auth/mfa/enroll")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .header(CSRF_HEADER, &alice.csrf)
        .send()
        .await;
    assert_problem(&unconfirmed, 403, "reauthentication_required");
    let reauth = client
        .post("/auth/reauthenticate")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .header(CSRF_HEADER, &alice.csrf)
        .json(&json!({ "password": "alice-demo-password" }))
        .send()
        .await;
    assert_eq!(reauth.status(), 200, "reauth failed: {}", reauth.text());
    assert_eq!(reauth.json::<Value>()["reauthenticated"], true);

    let enroll = client
        .post("/auth/mfa/enroll")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .header(CSRF_HEADER, &alice.csrf)
        .send()
        .await;
    assert_eq!(enroll.status(), 200, "enroll failed: {}", enroll.text());
    let enrollment = enroll.json::<Value>();
    let secret = enrollment["secret"].as_str().expect("secret").to_owned();
    let otpauth = enrollment["otpauthUrl"].as_str().expect("otpauth url");
    assert!(otpauth.starts_with("otpauth://totp/"));
    assert!(otpauth.contains(&format!("secret={secret}")));
    let recovery_codes: Vec<String> = enrollment["recoveryCodes"]
        .as_array()
        .expect("recovery codes")
        .iter()
        .map(|value| value.as_str().expect("code").to_owned())
        .collect();
    assert_eq!(recovery_codes.len(), 10);

    let again = client
        .post("/auth/mfa/enroll")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .header(CSRF_HEADER, &alice.csrf)
        .send()
        .await;
    assert_problem(&again, 409, "mfa_already_enrolled");

    // Next login for alice returns a challenge without setting a cookie.
    let step_one = client
        .post("/auth/login")
        .header("host", HOST)
        .json(&json!({ "username": "alice", "password": "alice-demo-password" }))
        .send()
        .await;
    assert_eq!(step_one.status(), 200, "{}", step_one.text());
    assert!(step_one.header("set-cookie").is_none());
    let step_one_body = step_one.json::<Value>();
    assert_eq!(step_one_body["mfaRequired"], true);
    let challenge_one = step_one_body["challenge"]
        .as_str()
        .expect("challenge")
        .to_owned();

    // A wrong code consumes the challenge; replaying it with a valid code
    // still fails, forcing a fresh password login.
    let wrong = client
        .post("/auth/mfa/verify")
        .header("host", HOST)
        .json(&json!({ "challenge": challenge_one, "code": "12345" }))
        .send()
        .await;
    assert_problem(&wrong, 401, "unauthorized");
    let code = generate_totp(&secret, TotpConfig::default(), SystemTime::now()).expect("totp");
    let consumed = client
        .post("/auth/mfa/verify")
        .header("host", HOST)
        .json(&json!({ "challenge": challenge_one, "code": code }))
        .send()
        .await;
    assert_problem(&consumed, 401, "mfa_challenge_invalid");

    // Fresh login + valid TOTP starts a session.
    let step_two = client
        .post("/auth/login")
        .header("host", HOST)
        .json(&json!({ "username": "alice", "password": "alice-demo-password" }))
        .send()
        .await;
    let challenge_two = step_two.json::<Value>()["challenge"]
        .as_str()
        .expect("challenge")
        .to_owned();
    let verified = client
        .post("/auth/mfa/verify")
        .header("host", HOST)
        .json(&json!({ "challenge": challenge_two, "code": code }))
        .send()
        .await;
    assert_eq!(verified.status(), 200, "verify failed: {}", verified.text());
    let set_cookie = verified
        .header("set-cookie")
        .expect("verify sets session cookie")
        .to_owned();
    assert!(set_cookie.contains("HttpOnly"));
    let verified_body = verified.json::<Value>();
    let mfa_cookie = cookie_pair(&set_cookie);
    let mfa_csrf = verified_body["csrfToken"]
        .as_str()
        .expect("csrf")
        .to_owned();
    assert!(verified_body["refreshToken"].is_string());
    let me = client
        .get("/me")
        .header("host", HOST)
        .header("cookie", &mfa_cookie)
        .send()
        .await;
    assert_eq!(me.status(), 200);
    assert_eq!(me.json::<Value>()["subject"], "user-alice");

    // The same TOTP code (same time step) cannot be reused with a new
    // challenge.
    let step_three = client
        .post("/auth/login")
        .header("host", HOST)
        .json(&json!({ "username": "alice", "password": "alice-demo-password" }))
        .send()
        .await;
    let challenge_three = step_three.json::<Value>()["challenge"]
        .as_str()
        .expect("challenge")
        .to_owned();
    let replayed_code = client
        .post("/auth/mfa/verify")
        .header("host", HOST)
        .json(&json!({ "challenge": challenge_three, "code": code }))
        .send()
        .await;
    assert_problem(&replayed_code, 401, "unauthorized");

    // A recovery code works once, tolerates lowercase/spaces, and starts a
    // session; reusing it fails.
    let messy_recovery = recovery_codes[0].to_ascii_lowercase().replace('-', " ");
    let step_four = client
        .post("/auth/login")
        .header("host", HOST)
        .json(&json!({ "username": "alice", "password": "alice-demo-password" }))
        .send()
        .await;
    let challenge_four = step_four.json::<Value>()["challenge"]
        .as_str()
        .expect("challenge")
        .to_owned();
    let recovered = client
        .post("/auth/mfa/verify")
        .header("host", HOST)
        .json(&json!({ "challenge": challenge_four, "code": messy_recovery }))
        .send()
        .await;
    assert_eq!(
        recovered.status(),
        200,
        "recovery failed: {}",
        recovered.text()
    );

    let step_five = client
        .post("/auth/login")
        .header("host", HOST)
        .json(&json!({ "username": "alice", "password": "alice-demo-password" }))
        .send()
        .await;
    let challenge_five = step_five.json::<Value>()["challenge"]
        .as_str()
        .expect("challenge")
        .to_owned();
    let reused_recovery = client
        .post("/auth/mfa/verify")
        .header("host", HOST)
        .json(&json!({ "challenge": challenge_five, "code": recovery_codes[0] }))
        .send()
        .await;
    assert_problem(&reused_recovery, 401, "unauthorized");

    // Other users are unaffected and the audit trail records MFA events
    // without leaking secrets, challenges, recovery codes, or TOTP codes.
    let bob = login(&client, "bob", "bob-demo-password").await;
    assert!(bob.cookie.starts_with("sefir_session="));
    let admin = login(&client, "admin", "admin-demo-password").await;
    let audit = client
        .get("/admin/audit")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .send()
        .await;
    assert_eq!(audit.status(), 200);
    let events = audit.json::<Value>();
    let actions: Vec<&str> = events
        .as_array()
        .expect("events")
        .iter()
        .filter_map(|event| event["action"].as_str())
        .collect();
    for expected in [
        "mfa_enrolled",
        "mfa_challenge_issued",
        "mfa_verified",
        "mfa_failed",
        "login_succeeded",
    ] {
        assert!(
            actions.contains(&expected),
            "missing audit action `{expected}` in {actions:?}"
        );
    }
    let serialized = serde_json::to_string(&events).expect("audit serializes");
    for secret_value in [
        secret.as_str(),
        recovery_codes[0].as_str(),
        challenge_one.as_str(),
        challenge_two.as_str(),
        mfa_csrf.as_str(),
        "alice-demo-password",
    ] {
        assert!(
            !serialized.contains(secret_value),
            "audit output leaked a secret"
        );
    }
}

#[tokio::test]
async fn admin_panel_apis_manage_users_sessions_refresh_families_keys_and_audit() {
    let client = client();

    // Anonymous and non-admin callers are rejected.
    let anonymous = client
        .get("/admin/summary")
        .header("host", HOST)
        .send()
        .await;
    assert_problem(&anonymous, 401, "unauthorized");
    let alice = login(&client, "alice", "alice-demo-password").await;
    let forbidden = client
        .get("/admin/summary")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .send()
        .await;
    assert_problem(&forbidden, 403, "forbidden");
    let admin = login(&client, "admin", "admin-demo-password").await;

    // Enroll alice in MFA so the admin views show MFA state.
    let alice_reauth = client
        .post("/auth/reauthenticate")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .header(CSRF_HEADER, &alice.csrf)
        .json(&json!({ "password": "alice-demo-password" }))
        .send()
        .await;
    assert_eq!(alice_reauth.status(), 200, "{}", alice_reauth.text());
    let enroll = client
        .post("/auth/mfa/enroll")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .header(CSRF_HEADER, &alice.csrf)
        .send()
        .await;
    assert_eq!(enroll.status(), 200, "{}", enroll.text());

    // Dashboard summary.
    let summary = client
        .get("/admin/summary")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .send()
        .await;
    assert_eq!(summary.status(), 200, "{}", summary.text());
    let summary = summary.json::<Value>();
    assert_eq!(summary["users"], 4);
    assert_eq!(summary["mfaEnrolledUsers"], 1);
    assert!(summary["activeSessions"].as_u64().expect("sessions") >= 2);
    assert_eq!(summary["apiKeys"], 0);
    assert!(summary["auditEvents"].as_u64().expect("audit") >= 1);

    // Users list, sorted by username, with roles and MFA state.
    let users = client
        .get("/admin/users")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .send()
        .await;
    assert_eq!(users.status(), 200);
    let users = users.json::<Vec<Value>>();
    let usernames: Vec<&str> = users
        .iter()
        .filter_map(|user| user["username"].as_str())
        .collect();
    assert_eq!(usernames, ["admin", "alice", "bob", "viewer"]);
    let alice_user = users
        .iter()
        .find(|user| user["username"] == "alice")
        .expect("alice");
    assert_eq!(alice_user["mfaEnrolled"], true);
    assert_eq!(alice_user["roles"], json!(["member"]));
    assert_eq!(
        users
            .iter()
            .find(|user| user["username"] == "admin")
            .expect("admin")["mfaEnrolled"],
        false
    );

    // Sensitive admin mutations require recent re-authentication; wrong and
    // missing confirmation attempts are audited.
    let blocked = client
        .post("/admin/api-keys")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .header(CSRF_HEADER, &admin.csrf)
        .json(&json!({ "subject": "blocked", "roles": ["viewer"] }))
        .send()
        .await;
    assert_problem(&blocked, 403, "reauthentication_required");
    let wrong_reauth = client
        .post("/auth/reauthenticate")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .header(CSRF_HEADER, &admin.csrf)
        .json(&json!({ "password": "wrong-password" }))
        .send()
        .await;
    assert_problem(&wrong_reauth, 401, "unauthorized");
    let reauth = client
        .post("/auth/reauthenticate")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .header(CSRF_HEADER, &admin.csrf)
        .json(&json!({ "password": "admin-demo-password" }))
        .send()
        .await;
    assert_eq!(reauth.status(), 200, "reauth failed: {}", reauth.text());
    let reauth_body = reauth.json::<Value>();
    assert_eq!(reauth_body["reauthenticated"], true);
    assert_eq!(reauth_body["expiresIn"], 300);

    // API keys: create returns the raw key once; the list never contains it.
    let bad_roles = client
        .post("/admin/api-keys")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .header(CSRF_HEADER, &admin.csrf)
        .json(&json!({ "subject": "bad", "roles": ["superuser"] }))
        .send()
        .await;
    assert_problem(&bad_roles, 422, "unprocessable_entity");

    let created = client
        .post("/admin/api-keys")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .header(CSRF_HEADER, &admin.csrf)
        .json(&json!({
            "subject": "service-reports",
            "roles": ["viewer"],
            "scopes": ["todos:read"],
            "expiresInDays": 30
        }))
        .send()
        .await;
    assert_eq!(created.status(), 201, "{}", created.text());
    let created = created.json::<Value>();
    let raw_key = created["key"].as_str().expect("raw key").to_owned();
    let key_id = created["record"]["id"].as_str().expect("key id").to_owned();
    assert!(raw_key.starts_with("sfk_"));
    assert_eq!(created["record"]["subject"], "service-reports");
    assert_eq!(created["record"]["roles"], json!(["viewer"]));
    assert_eq!(created["record"]["active"], true);

    let listed = client
        .get("/admin/api-keys")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .send()
        .await;
    assert_eq!(listed.status(), 200);
    assert!(!listed.text().contains(&raw_key));
    assert!(!listed.text().contains("keyHash"));
    assert_eq!(listed.json::<Vec<Value>>().len(), 1);

    // The issued key authenticates as its subject/roles (GET allowed, write
    // denied for viewer; bearer auth needs no CSRF token).
    let read_with_key = client
        .get("/todos")
        .header("host", HOST)
        .bearer(&raw_key)
        .send()
        .await;
    assert_eq!(read_with_key.status(), 200);
    let write_with_key = client
        .post("/todos")
        .header("host", HOST)
        .bearer(&raw_key)
        .json(&json!({ "title": "not allowed" }))
        .send()
        .await;
    assert_problem(&write_with_key, 403, "forbidden");

    let revoked_key = client
        .delete(&format!("/admin/api-keys/{key_id}"))
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .header(CSRF_HEADER, &admin.csrf)
        .send()
        .await;
    assert_eq!(revoked_key.status(), 200);
    assert_eq!(revoked_key.json::<Value>()["ok"], true);
    let revoked_again = client
        .delete(&format!("/admin/api-keys/{key_id}"))
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .header(CSRF_HEADER, &admin.csrf)
        .send()
        .await;
    assert_problem(&revoked_again, 404, "not_found");
    let after_revoke = client
        .get("/todos")
        .header("host", HOST)
        .bearer(&raw_key)
        .send()
        .await;
    assert_problem(&after_revoke, 401, "unauthorized");

    // Sessions: list, find alice's active session, revoke it, and prove the
    // cookie is no longer accepted.
    let sessions = client
        .get("/admin/sessions")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .send()
        .await;
    assert_eq!(sessions.status(), 200);
    let sessions = sessions.json::<Vec<Value>>();
    let alice_session = sessions
        .iter()
        .find(|session| session["subject"] == "user-alice" && session["active"] == true)
        .expect("alice session");
    let alice_session_id = alice_session["id"].as_str().expect("session id").to_owned();
    assert!(
        !sessions
            .iter()
            .any(|session| session.get("csrfHash").is_some())
    );

    let revoked_session = client
        .delete(&format!("/admin/sessions/{alice_session_id}"))
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .header(CSRF_HEADER, &admin.csrf)
        .send()
        .await;
    assert_eq!(revoked_session.status(), 200, "{}", revoked_session.text());
    let alice_me = client
        .get("/me")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .send()
        .await;
    assert_problem(&alice_me, 401, "unauthorized");
    let revoke_missing = client
        .delete("/admin/sessions/does-not-exist")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .header(CSRF_HEADER, &admin.csrf)
        .send()
        .await;
    assert_problem(&revoke_missing, 404, "not_found");

    // Refresh families: metadata only (no token hashes), revoke family kills
    // alice's refresh token.
    let families = client
        .get("/admin/refresh-families")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .send()
        .await;
    assert_eq!(families.status(), 200);
    assert!(!families.text().contains("tokenHash"));
    let families = families.json::<Vec<Value>>();
    let alice_family = families
        .iter()
        .find(|family| family["subject"] == "user-alice")
        .expect("alice family");
    let family_id = alice_family["familyId"]
        .as_str()
        .expect("family id")
        .to_owned();
    assert_eq!(alice_family["activeTokens"], 1);
    assert_eq!(alice_family["revoked"], false);

    let revoke_family = client
        .post(&format!("/admin/refresh-families/{family_id}/revoke"))
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .header(CSRF_HEADER, &admin.csrf)
        .send()
        .await;
    assert_eq!(revoke_family.status(), 200, "{}", revoke_family.text());
    let refresh_after = client
        .post("/auth/refresh")
        .header("host", HOST)
        .json(&json!({ "refreshToken": alice.refresh }))
        .send()
        .await;
    assert_problem(&refresh_after, 401, "session_expired");

    // Audit filters and targeted admin events; raw API keys never appear.
    let reauth_events = client
        .get("/admin/audit?action=reauthenticated&subject=user-admin")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .send()
        .await
        .json::<Vec<Value>>();
    assert_eq!(reauth_events.len(), 1);
    assert_eq!(reauth_events[0]["subject"], "user-admin");
    let reauth_failures = client
        .get("/admin/audit?action=reauthentication_failed")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .send()
        .await
        .json::<Vec<Value>>();
    assert!(
        reauth_failures
            .iter()
            .any(|event| event["reason"] == "invalid_password")
    );
    let filtered = client
        .get("/admin/audit?action=api_key_created&limit=10")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .send()
        .await;
    assert_eq!(filtered.status(), 200);
    let filtered_text = filtered.text();
    assert!(!filtered_text.contains(&raw_key));
    let events = serde_json::from_str::<Vec<Value>>(&filtered_text).expect("events");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["action"], "api_key_created");
    assert_eq!(events[0]["subject"], "user-admin");
    assert_eq!(events[0]["target"], key_id);

    let limited = client
        .get("/admin/audit?limit=2")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .send()
        .await;
    assert_eq!(limited.json::<Vec<Value>>().len(), 2);
    let denied = client
        .get("/admin/audit?outcome=denied")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .send()
        .await;
    assert!(
        denied
            .json::<Vec<Value>>()
            .iter()
            .all(|event| event["outcome"] == "denied")
    );
}

#[tokio::test]
async fn admin_spa_is_served_with_embedded_assets_and_hardened_headers() {
    let client = client();

    // Hash-based SPA routes live under `/admin#/...`; unknown non-API paths
    // still receive the app shell, while admin API routes stay protected.
    for path in ["/admin", "/admin/", "/admin/unknown-deep-link"] {
        let response = client.get(path).header("host", HOST).send().await;
        assert_eq!(response.status(), 200, "GET {path}");
        assert_eq!(
            response.header("content-type"),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(response.header("cache-control"), Some("no-store"));
        assert_eq!(response.header("x-content-type-options"), Some("nosniff"));
        let csp = response
            .header("content-security-policy")
            .expect("admin CSP header");
        assert!(csp.contains("default-src 'self'"), "{csp}");
        assert!(csp.contains("script-src 'self';"), "{csp}");
        assert!(csp.contains("style-src 'self';"), "{csp}");
        assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
        assert!(!csp.contains("unsafe-inline"), "{csp}");
        assert!(!csp.contains("unsafe-eval"), "{csp}");
        let body = response.text();
        assert!(body.contains("<div id=\"root\"></div>"));
        assert!(body.contains("/admin/assets/app.js"));
        assert!(body.contains("/admin/assets/app.css"));
    }

    let js = client
        .get("/admin/assets/app.js")
        .header("host", HOST)
        .send()
        .await;
    assert_eq!(js.status(), 200);
    assert_eq!(
        js.header("content-type"),
        Some("text/javascript; charset=utf-8")
    );
    assert!(
        js.header("cache-control")
            .expect("cache header")
            .contains("immutable")
    );
    assert!(js.bytes().len() > 10_000);
    assert!(js.text().contains("Sefir"));

    let css = client
        .get("/admin/assets/app.css")
        .header("host", HOST)
        .send()
        .await;
    assert_eq!(css.status(), 200);
    assert_eq!(css.header("content-type"), Some("text/css; charset=utf-8"));
    assert!(css.bytes().len() > 1_000);

    let icon = client
        .get("/admin/assets/sefir-icon.svg")
        .header("host", HOST)
        .send()
        .await;
    assert_eq!(icon.status(), 200);
    assert_eq!(icon.header("content-type"), Some("image/svg+xml"));
    assert!(icon.text().contains("<svg"));

    let missing_asset = client
        .get("/admin/assets/missing.js")
        .header("host", HOST)
        .send()
        .await;
    assert_problem(&missing_asset, 404, "not_found");

    // Admin API names still resolve to their protected handlers rather than
    // the SPA fallback.
    let sessions_api = client
        .get("/admin/sessions")
        .header("host", HOST)
        .send()
        .await;
    assert_problem(&sessions_api, 401, "unauthorized");
}

#[tokio::test]
async fn mcp_endpoint_exposes_demo_routes_and_openapi_to_ai_coding_tools() {
    let client = client();

    let init = client
        .post("/mcp")
        .header("host", HOST)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-06-18" }
        }))
        .send()
        .await;
    assert_eq!(init.status(), 200, "{}", init.text());
    let init = init.json::<Value>();
    assert_eq!(
        init["result"]["serverInfo"]["name"],
        "Sefir Secure API Example"
    );
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");

    let routes = client
        .post("/mcp")
        .header("host", HOST)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "list_routes", "arguments": {} }
        }))
        .send()
        .await
        .json::<Value>();
    let routes = routes["result"]["structuredContent"]["routes"]
        .as_array()
        .expect("routes");
    let keys: Vec<(&str, &str)> = routes
        .iter()
        .filter_map(|route| Some((route["method"].as_str()?, route["path"].as_str()?)))
        .collect();
    for expected in [
        ("POST", "/auth/login"),
        ("GET", "/todos"),
        ("POST", "/todos"),
        ("GET", "/admin/summary"),
        ("POST", "/admin/api-keys"),
        ("GET", "/admin/audit"),
    ] {
        assert!(
            keys.contains(&expected),
            "missing route {expected:?} in {keys:?}"
        );
    }
    // Hidden static admin asset routes are excluded by default.
    assert!(
        !keys
            .iter()
            .any(|(_, path)| path.starts_with("/admin/assets/"))
    );

    let openapi = client
        .post("/mcp")
        .header("host", HOST)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "get_openapi", "arguments": {} }
        }))
        .send()
        .await
        .json::<Value>();
    let document = &openapi["result"]["structuredContent"];
    assert_eq!(document["openapi"], "3.1.0");
    assert_eq!(document["info"]["title"], "Sefir Secure API Example");
    assert!(document["paths"]["/todos"]["get"].is_object());
    assert!(document["paths"]["/auth/login"]["post"].is_object());
    assert!(document["paths"]["/admin/api-keys"]["post"].is_object());

    let info = client
        .post("/mcp")
        .header("host", HOST)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "framework_info", "arguments": {} }
        }))
        .send()
        .await
        .json::<Value>();
    let features: Vec<&str> = info["result"]["structuredContent"]["features"]
        .as_array()
        .expect("features")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(features.contains(&"mcp"));
    assert!(features.contains(&"auth"));
    assert!(features.contains(&"openapi"));

    // GET is not part of the endpoint.
    let get = client.get("/mcp").header("host", HOST).send().await;
    assert_eq!(get.status(), 405);
}

#[tokio::test]
async fn reauthentication_requires_mfa_once_enrolled() {
    let client = client();
    let alice = login(&client, "alice", "alice-demo-password").await;
    let first_reauth = client
        .post("/auth/reauthenticate")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .header(CSRF_HEADER, &alice.csrf)
        .json(&json!({ "password": "alice-demo-password" }))
        .send()
        .await;
    assert_eq!(first_reauth.status(), 200);
    let enroll = client
        .post("/auth/mfa/enroll")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .header(CSRF_HEADER, &alice.csrf)
        .send()
        .await;
    assert_eq!(enroll.status(), 200);
    let recovery = enroll.json::<Value>()["recoveryCodes"][0]
        .as_str()
        .expect("recovery code")
        .to_owned();

    let challenge = client
        .post("/auth/reauthenticate")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .header(CSRF_HEADER, &alice.csrf)
        .json(&json!({ "password": "alice-demo-password" }))
        .send()
        .await;
    assert_eq!(challenge.status(), 200, "{}", challenge.text());
    let body = challenge.json::<Value>();
    assert_eq!(body["mfaRequired"], true);
    let token = body["challenge"].as_str().expect("challenge").to_owned();

    let bad = client
        .post("/auth/reauthenticate/mfa")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .header(CSRF_HEADER, &alice.csrf)
        .json(&json!({ "challenge": token, "code": "not-a-code" }))
        .send()
        .await;
    assert_problem(&bad, 401, "unauthorized");

    let challenge = client
        .post("/auth/reauthenticate")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .header(CSRF_HEADER, &alice.csrf)
        .json(&json!({ "password": "alice-demo-password" }))
        .send()
        .await
        .json::<Value>();
    let token = challenge["challenge"].as_str().expect("challenge");
    let verified = client
        .post("/auth/reauthenticate/mfa")
        .header("host", HOST)
        .header("cookie", &alice.cookie)
        .header(CSRF_HEADER, &alice.csrf)
        .json(&json!({ "challenge": token, "code": recovery }))
        .send()
        .await;
    assert_eq!(verified.status(), 200, "{}", verified.text());
    assert_eq!(verified.json::<Value>()["reauthenticated"], true);

    // A JWT/API-key style bearer principal cannot use session reauth.
    let bearer = client
        .post("/auth/reauthenticate")
        .header("host", HOST)
        .bearer("not-a-session-token")
        .json(&json!({ "password": "alice-demo-password" }))
        .send()
        .await;
    assert_problem(&bearer, 401, "unauthorized");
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

#[tokio::test]
async fn redis_shared_stores_work_across_app_instances() {
    let Some(url) = std::env::var("REDIS_URL")
        .ok()
        .filter(|value| !value.is_empty())
    else {
        eprintln!("skipping Redis shared-store test: REDIS_URL is not set");
        return;
    };
    let first = TestClient::new(
        sefir_example_secure_api::app_with_redis(&url)
            .await
            .expect("first Redis-backed app"),
    );
    let second = TestClient::new(
        sefir_example_secure_api::app_with_redis(&url)
            .await
            .expect("second Redis-backed app"),
    );

    // Shared per-account throttle: failures recorded through instance 1 lock
    // the same account on instance 2.
    let username = format!("nobody-{}", uuid::Uuid::new_v4());
    for _ in 0..5 {
        let failed = first
            .post("/auth/login")
            .header("host", HOST)
            .json(&json!({ "username": username, "password": "wrong-password" }))
            .send()
            .await;
        assert_problem(&failed, 401, "unauthorized");
    }
    let throttled = second
        .post("/auth/login")
        .header("host", HOST)
        .json(&json!({ "username": username, "password": "wrong-password" }))
        .send()
        .await;
    assert_problem(&throttled, 429, "login_throttled");

    // Shared sessions and recent-auth windows across independent app routers.
    let admin = login(&first, "admin", "admin-demo-password").await;
    let me = second
        .get("/me")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .send()
        .await;
    assert_eq!(me.status(), 200, "shared session failed: {}", me.text());
    assert_eq!(me.json::<Value>()["subject"], "user-admin");

    let reauth = first
        .post("/auth/reauthenticate")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .header("x-csrf-token", &admin.csrf)
        .json(&json!({ "password": "admin-demo-password" }))
        .send()
        .await;
    assert_eq!(reauth.status(), 200, "reauth failed: {}", reauth.text());

    let sensitive = second
        .delete("/admin/api-keys/does-not-exist")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .header("x-csrf-token", &admin.csrf)
        .send()
        .await;
    assert_problem(&sensitive, 404, "not_found");
}

#[tokio::test]
#[ignore = "longer local soak smoke; run manually with --ignored"]
async fn soak_many_requests_stay_consistent() {
    let client = client();
    for _ in 0..1_000 {
        let response = client
            .get("/openapi.json")
            .header("host", HOST)
            .send()
            .await;
        assert_eq!(response.status(), 200);
        let response = client.get("/docs").header("host", HOST).send().await;
        assert_eq!(response.status(), 200);
    }
    let login = login(&client, "alice", "alice-demo-password").await;
    let me = client
        .get("/me")
        .header("host", HOST)
        .header("cookie", &login.cookie)
        .send()
        .await;
    assert_eq!(me.status(), 200);
}

#[tokio::test]
async fn admin_user_crud_and_pagination_require_recent_admin() {
    let client = client();
    let admin = login(&client, "admin", "admin-demo-password").await;
    let username = format!("ops-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);

    // Sensitive admin mutations require recent re-authentication.
    let without_reauth = client
        .post("/admin/users")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .header("x-csrf-token", &admin.csrf)
        .json(&json!({
            "username": username,
            "password": "temporary-password",
            "roles": ["member"]
        }))
        .send()
        .await;
    assert_problem(&without_reauth, 403, "reauthentication_required");

    let reauth = client
        .post("/auth/reauthenticate")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .header("x-csrf-token", &admin.csrf)
        .json(&json!({ "password": "admin-demo-password" }))
        .send()
        .await;
    assert_eq!(reauth.status(), 200, "{}", reauth.text());

    let created = client
        .post("/admin/users")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .header("x-csrf-token", &admin.csrf)
        .json(&json!({
            "username": username,
            "password": "temporary-password",
            "roles": ["member", "viewer"]
        }))
        .send()
        .await;
    assert_eq!(created.status(), 201, "{}", created.text());
    let created_body = created.json::<Value>();
    assert_eq!(created_body["username"], username);
    assert_eq!(created_body["roles"], json!(["member", "viewer"]));
    assert_eq!(created_body["mfaEnrolled"], false);

    let duplicate = client
        .post("/admin/users")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .header("x-csrf-token", &admin.csrf)
        .json(&json!({
            "username": username,
            "password": "temporary-password",
            "roles": ["member"]
        }))
        .send()
        .await;
    assert_problem(&duplicate, 409, "user_exists");

    // Pagination parameters slice the sorted user list.
    let page = client
        .get("/admin/users?limit=1&offset=1")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .send()
        .await;
    assert_eq!(page.status(), 200, "{}", page.text());
    assert_eq!(page.json::<Vec<Value>>().len(), 1);

    let updated = client
        .patch(&format!("/admin/users/{username}"))
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .header("x-csrf-token", &admin.csrf)
        .json(&json!({ "roles": ["admin"], "password": "new-password-123" }))
        .send()
        .await;
    assert_eq!(updated.status(), 200, "{}", updated.text());
    assert_eq!(updated.json::<Value>()["roles"], json!(["admin"]));

    // Self-demotion and self-deletion are refused.
    let self_demote = client
        .patch("/admin/users/admin")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .header("x-csrf-token", &admin.csrf)
        .json(&json!({ "roles": ["member"] }))
        .send()
        .await;
    assert_problem(&self_demote, 422, "unprocessable_entity");
    let self_delete = client
        .delete("/admin/users/admin")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .header("x-csrf-token", &admin.csrf)
        .send()
        .await;
    assert_problem(&self_delete, 422, "unprocessable_entity");

    let deleted = client
        .delete(&format!("/admin/users/{username}"))
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .header("x-csrf-token", &admin.csrf)
        .send()
        .await;
    assert_eq!(deleted.status(), 200, "{}", deleted.text());
    assert_eq!(deleted.json::<Value>()["ok"], true);

    // Audit trail records the admin user lifecycle.
    let audit = client
        .get("/admin/audit?action=user_created&limit=10")
        .header("host", HOST)
        .header("cookie", &admin.cookie)
        .send()
        .await;
    let events = audit.json::<Vec<Value>>();
    assert!(
        events
            .iter()
            .any(|event| event["target"] == username.as_str())
    );
}
