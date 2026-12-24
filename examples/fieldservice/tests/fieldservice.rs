//! End-to-end test of the example with real sessions and CSRF protection.
//!
//! Runs when `DATABASE_URL` points at a disposable PostgreSQL database and
//! skips otherwise.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use sefir::prelude::*;
use sefir::test::{TestClient, TestResponse};
use sefir_commerce::money::Currency;
use sefir_example_fieldservice::{Config, build_app};
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

const HOST: &str = "127.0.0.1:3000";
const SECRET: &str = "0123456789abcdef0123456789abcdef";
const ADMIN_PASSWORD: &str = "correct horse battery staple";

struct Session {
    cookie: String,
    csrf: String,
}

fn config(admin_email: &str) -> Option<Config> {
    Some(Config {
        database_url: std::env::var("DATABASE_URL")
            .ok()
            .filter(|url| !url.is_empty())?,
        allowed_hosts: vec![HOST.to_owned()],
        assume_https: false,
        insecure_cookies: true,
        production: false,
        currency: Currency::Try,
        tax_inclusive: true,
        default_tax_bps: 2_000,
        utc_offset_minutes: 180,
        webhook_secret: Secret::new(SECRET.to_owned()),
        admin_email: Some(admin_email.to_owned()),
        admin_password: Some(Secret::new(ADMIN_PASSWORD.to_owned())),
    })
}

async fn send(
    client: &TestClient,
    method: &str,
    path: &str,
    session: Option<&Session>,
    body: Option<Value>,
) -> TestResponse {
    let mut request = match method {
        "GET" => client.get(path),
        "POST" => client.post(path),
        "PUT" => client.put(path),
        other => panic!("method {other}"),
    }
    .header("host", HOST);
    if let Some(session) = session {
        request = request.header("cookie", &session.cookie);
        if method != "GET" {
            request = request.header("x-csrf-token", &session.csrf);
        }
    }
    if let Some(body) = body {
        request = request.json(&body);
    }
    request.send().await
}

async fn ok(
    client: &TestClient,
    method: &str,
    path: &str,
    session: &Session,
    body: Option<Value>,
) -> Value {
    let response = send(client, method, path, Some(session), body).await;
    assert!(
        response.status() < 300,
        "{method} {path} -> {} {}",
        response.status(),
        response.text()
    );
    response.json()
}

async fn login(client: &TestClient, email: &str, password: &str) -> Session {
    let response = send(
        client,
        "POST",
        "/auth/login",
        None,
        Some(json!({"email": email, "password": password})),
    )
    .await;
    assert_eq!(response.status(), 200, "{}", response.text());
    let set_cookie = response
        .header("set-cookie")
        .expect("session cookie")
        .to_owned();
    Session {
        cookie: set_cookie.split(';').next().unwrap().to_owned(),
        csrf: response.json::<Value>()["csrf_token"]
            .as_str()
            .unwrap()
            .to_owned(),
    }
}

fn window(minutes_from_now: i64) -> (String, String) {
    let start = (OffsetDateTime::now_utc() + Duration::minutes(minutes_from_now))
        .replace_nanosecond(0)
        .unwrap();
    (
        start.format(&Rfc3339).unwrap(),
        (start + Duration::minutes(90)).format(&Rfc3339).unwrap(),
    )
}

#[tokio::test]
async fn a_request_becomes_a_paid_reviewed_job_with_private_location() {
    let tag = Uuid::new_v4().simple().to_string();
    let admin_email = format!("admin-{tag}@example.com");
    let Some(config) = config(&admin_email) else {
        eprintln!("skipping: DATABASE_URL is not set");
        return;
    };
    let client = TestClient::new(build_app(config).await.expect("app"));

    // Accounts and roles.
    let customer_email = format!("ada-{tag}@example.com");
    let created = send(
        &client,
        "POST",
        "/auth/register",
        None,
        Some(json!({"email": customer_email, "password": "a long enough password"})),
    )
    .await;
    assert_eq!(created.status(), 201, "{}", created.text());
    let admin = login(&client, &admin_email, ADMIN_PASSWORD).await;
    let customer = login(&client, &customer_email, "a long enough password").await;
    assert_eq!(
        send(
            &client,
            "POST",
            "/service/admin/services",
            Some(&customer),
            Some(json!({"name": "x", "default_price": {"amount_minor": 1, "currency": "TRY"}, "duration_minutes": 30}))
        )
        .await
        .status(),
        403
    );

    // The company sets up a service and a technician account.
    let service = ok(
        &client,
        "POST",
        "/service/admin/services",
        &admin,
        Some(json!({
        "name": format!("Boiler repair {tag}"),
        "default_price": {"amount_minor": 50_000, "currency": "TRY"},
        "duration_minutes": 90, "warranty_days": 30})),
    )
    .await;
    let tech_email = format!("tech-{tag}@example.com");
    let technician = ok(
        &client,
        "POST",
        "/service/admin/technician-accounts",
        &admin,
        Some(json!({
        "email": tech_email, "password": "another long password", "name": "Mehmet",
        "skills": [service["id"]], "base": {"lat": 41.01, "lng": 28.98}})),
    )
    .await;
    let duplicate = send(
        &client,
        "POST",
        "/service/admin/technician-accounts",
        Some(&admin),
        Some(json!({
        "email": tech_email, "password": "another long password", "name": "Again", "skills": []})),
    )
    .await;
    assert_eq!(duplicate.status(), 409);
    let tech = login(&client, &tech_email, "another long password").await;
    assert_eq!(
        send(&client, "GET", "/service/tech/jobs", Some(&customer), None)
            .await
            .status(),
        403,
        "customers are not technicians"
    );

    // CSRF: a cookie alone cannot change state.
    let no_csrf = client
        .post("/service/requests")
        .header("host", HOST)
        .header("cookie", &customer.cookie)
        .json(&json!({"service_id": service["id"], "title": "x", "address": "y"}))
        .send()
        .await;
    assert_eq!(no_csrf.status(), 403);

    // Request, quote, accept, schedule.
    let order = ok(&client, "POST", "/service/requests", &customer, Some(json!({
        "service_id": service["id"], "title": "Boiler leaks", "address": "1 Main St", "site": {"lat": 41.0, "lng": 29.0}}))).await;
    let id = order["id"].as_str().unwrap();
    ok(&client, "POST", &format!("/service/admin/orders/{id}/quote"), &admin, Some(json!({"lines": [{
        "kind": "labor", "description": "Repair", "quantity": 1, "unit_price": {"amount_minor": 12_000, "currency": "TRY"}}]}))).await;
    let approved = ok(
        &client,
        "POST",
        &format!("/service/orders/{id}/quote/accept"),
        &customer,
        None,
    )
    .await;
    assert_eq!(
        approved["quote"]["totals"]["tax"]["amount_minor"], 2_000,
        "20% inclusive VAT on 120.00"
    );
    let (start, end) = window(60);
    ok(
        &client,
        "POST",
        &format!("/service/admin/orders/{id}/schedule"),
        &admin,
        Some(json!({"technician_id": technician["id"], "start": start, "end": end})),
    )
    .await;

    // Location privacy: hidden until the technician allows it and travels.
    ok(
        &client,
        "POST",
        &format!("/service/tech/jobs/{id}/travel"),
        &tech,
        None,
    )
    .await;
    ok(
        &client,
        "POST",
        "/service/tech/position",
        &tech,
        Some(json!({"lat": 41.005, "lng": 29.005})),
    )
    .await;
    assert_eq!(
        ok(
            &client,
            "GET",
            &format!("/service/orders/{id}/location"),
            &customer,
            None
        )
        .await["shared"],
        false
    );
    let list = ok(&client, "GET", "/service/orders", &customer, None).await;
    assert_eq!(
        list["items"][0]["presence"], "en_route",
        "presence is shown in the list regardless"
    );
    ok(
        &client,
        "PUT",
        &format!("/service/tech/jobs/{id}/sharing"),
        &tech,
        Some(json!({"share": true})),
    )
    .await;
    ok(
        &client,
        "POST",
        "/service/tech/position",
        &tech,
        Some(json!({"lat": 41.005, "lng": 29.005})),
    )
    .await;
    assert_eq!(
        ok(
            &client,
            "GET",
            &format!("/service/orders/{id}/location"),
            &customer,
            None
        )
        .await["shared"],
        true
    );
    ok(
        &client,
        "PUT",
        "/service/tech/privacy",
        &tech,
        Some(json!({"mode": "blocked"})),
    )
    .await;
    assert_eq!(
        ok(
            &client,
            "GET",
            &format!("/service/orders/{id}/location"),
            &customer,
            None
        )
        .await["shared"],
        false
    );
    assert_eq!(
        ok(&client, "GET", "/service/orders", &customer, None).await["items"][0]["presence"],
        "en_route"
    );

    // Work, invoice, pay is covered by the module tests; check review and warranty here.
    ok(
        &client,
        "POST",
        &format!("/service/tech/jobs/{id}/start"),
        &tech,
        None,
    )
    .await;
    ok(
        &client,
        "POST",
        &format!("/service/tech/jobs/{id}/complete"),
        &tech,
        Some(json!({"summary": "Replaced the valve"})),
    )
    .await;
    let invoice = ok(&client, "POST", &format!("/service/admin/orders/{id}/invoice"), &admin, Some(json!({"lines": [{
        "kind": "labor", "description": "Repair", "quantity": 1, "unit_price": {"amount_minor": 12_000, "currency": "TRY"}}]}))).await;
    let intent = ok(
        &client,
        "POST",
        &format!("/service/invoices/{}/pay", invoice["id"].as_str().unwrap()),
        &customer,
        None,
    )
    .await;
    assert_eq!(intent["test_mode"], true);
    let reviewed = ok(
        &client,
        "POST",
        &format!("/service/orders/{id}/review"),
        &customer,
        Some(json!({"rating": 5, "comment": "Great"})),
    )
    .await;
    assert_eq!(reviewed["review"]["rating"], 5);
    let claim = ok(
        &client,
        "POST",
        &format!("/service/orders/{id}/claims"),
        &customer,
        Some(json!({"description": "Drips again"})),
    )
    .await;
    assert_eq!(claim["status"], "open");

    // Logging out ends the session.
    assert_eq!(
        send(&client, "POST", "/auth/logout", Some(&customer), None)
            .await
            .status(),
        204
    );
    assert_eq!(
        send(&client, "GET", "/service/orders", Some(&customer), None)
            .await
            .status(),
        401
    );
    assert_eq!(
        client
            .get("/healthz")
            .header("host", HOST)
            .send()
            .await
            .status(),
        200
    );
}

#[tokio::test]
async fn the_example_refuses_to_start_in_production_with_the_mock_provider() {
    let Some(mut config) = config("prod-check@example.com") else {
        return;
    };
    config.production = true;
    config.assume_https = true;
    let error = build_app(config).await.err().expect("must refuse");
    assert!(
        error.to_string().contains("not production ready"),
        "{error}"
    );
}
