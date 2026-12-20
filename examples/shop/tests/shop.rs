//! End-to-end test of the example shop with real sessions and CSRF protection.
//!
//! Runs when `DATABASE_URL` points at a disposable PostgreSQL database and
//! skips otherwise.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::time::SystemTime;

use sefir::prelude::*;
use sefir::test::{TestClient, TestResponse};
use sefir_commerce::money::Currency;
use sefir_commerce::payment::{MockPaymentProvider, SIGNATURE_HEADER};
use sefir_example_shop::{Config, build_app};
use serde_json::{Value, json};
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
    let csrf = response.json::<Value>()["csrf_token"]
        .as_str()
        .unwrap()
        .to_owned();
    Session {
        cookie: set_cookie.split(';').next().unwrap().to_owned(),
        csrf,
    }
}

#[tokio::test]
async fn a_customer_can_register_shop_pay_and_be_fulfilled() {
    let tag = Uuid::new_v4().simple().to_string();
    let admin_email = format!("admin-{tag}@example.com");
    let Some(config) = config(&admin_email) else {
        eprintln!("skipping: DATABASE_URL is not set");
        return;
    };
    let app = build_app(config).await.expect("app");
    let client = TestClient::new(app);

    // Accounts: registration validates, duplicates are rejected, wrong passwords fail uniformly.
    let customer_email = format!("ada-{tag}@example.com");
    let weak = send(
        &client,
        "POST",
        "/auth/register",
        None,
        Some(json!({"email": customer_email, "password": "short"})),
    )
    .await;
    assert_eq!(weak.status(), 422);
    let created = send(
        &client,
        "POST",
        "/auth/register",
        None,
        Some(json!({"email": customer_email, "password": "a long enough password"})),
    )
    .await;
    assert_eq!(created.status(), 201, "{}", created.text());
    let duplicate = send(
        &client,
        "POST",
        "/auth/register",
        None,
        Some(json!({"email": customer_email.to_uppercase(), "password": "a long enough password"})),
    )
    .await;
    assert_eq!(duplicate.status(), 409);
    let wrong = send(
        &client,
        "POST",
        "/auth/login",
        None,
        Some(json!({"email": customer_email, "password": "wrong password!"})),
    )
    .await;
    let unknown = send(
        &client,
        "POST",
        "/auth/login",
        None,
        Some(json!({"email": format!("nobody-{tag}@example.com"), "password": "wrong password!"})),
    )
    .await;
    assert_eq!((wrong.status(), unknown.status()), (401, 401));
    assert_eq!(
        wrong.json::<Value>()["detail"],
        unknown.json::<Value>()["detail"],
        "no account enumeration"
    );

    let admin = login(&client, &admin_email, ADMIN_PASSWORD).await;
    let customer = login(&client, &customer_email, "a long enough password").await;

    // Admin stocks the shop; a customer cannot.
    let sku = format!("MUG-{tag}");
    let product_body = json!({"sku": sku, "name": "Mug", "price": {"amount_minor": 12_000, "currency": "TRY"}, "initial_stock": 10});
    assert_eq!(
        send(
            &client,
            "POST",
            "/shop/admin/products",
            Some(&customer),
            Some(product_body.clone())
        )
        .await
        .status(),
        403
    );
    let product = send(
        &client,
        "POST",
        "/shop/admin/products",
        Some(&admin),
        Some(product_body),
    )
    .await;
    assert_eq!(product.status(), 201, "{}", product.text());
    let product: Value = product.json();
    let product_id = product["id"].as_str().unwrap();

    // CSRF: a cookie alone is not enough to change state.
    let no_csrf = client
        .put(&format!("/shop/cart/items/{product_id}"))
        .header("host", HOST)
        .header("cookie", &customer.cookie)
        .json(&json!({"quantity": 2}))
        .send()
        .await;
    assert_eq!(no_csrf.status(), 403);

    // Shop, check out, pay.
    let cart = send(
        &client,
        "PUT",
        &format!("/shop/cart/items/{product_id}"),
        Some(&customer),
        Some(json!({"quantity": 2})),
    )
    .await;
    assert_eq!(cart.status(), 200, "{}", cart.text());
    assert_eq!(
        cart.json::<Value>()["totals"]["gross"]["amount_minor"],
        24_000
    );
    let order = send(&client, "POST", "/shop/checkout", Some(&customer), Some(json!({"email": customer_email, "shipping": {"name":"Ada","line1":"1 St","city":"London","postal_code":"N1","country":"GB"}}))).await;
    assert_eq!(order.status(), 201, "{}", order.text());
    let order: Value = order.json();
    assert_eq!(
        order["totals"]["tax"]["amount_minor"], 4_000,
        "20% inclusive VAT on 240.00"
    );
    let order_id = order["id"].as_str().unwrap();

    let intent: Value = send(
        &client,
        "POST",
        &format!("/shop/orders/{order_id}/pay"),
        Some(&customer),
        None,
    )
    .await
    .json();
    let event = json!({"id": format!("evt-{tag}"), "type": "payment.succeeded", "provider_ref": intent["provider_ref"], "amount_minor": 24_000, "currency": "TRY"});
    let bytes = serde_json::to_vec(&event).unwrap();
    let provider = MockPaymentProvider::new(Secret::new(SECRET.to_owned())).unwrap();
    let signature = provider.sign(&bytes, SystemTime::now()).unwrap();
    let hook = client
        .post("/shop/webhooks/payments")
        .header("host", HOST)
        .header(SIGNATURE_HEADER, &signature)
        .body(bytes)
        .send()
        .await;
    assert_eq!(hook.status(), 200, "{}", hook.text());
    assert_eq!(hook.json::<Value>()["status"], "paid");

    // Fulfilment.
    let shipped = send(
        &client,
        "POST",
        &format!("/shop/admin/orders/{order_id}/ship"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(shipped.json::<Value>()["status"], "shipped");
    let mine = send(
        &client,
        "GET",
        &format!("/shop/orders/{order_id}"),
        Some(&customer),
        None,
    )
    .await
    .json::<Value>();
    assert_eq!(mine["status"], "shipped");
    assert_eq!(mine["payment"]["status"], "succeeded");

    // Logging out ends the session.
    assert_eq!(
        send(&client, "POST", "/auth/logout", Some(&customer), None)
            .await
            .status(),
        204
    );
    assert_eq!(
        send(&client, "GET", "/shop/cart", Some(&customer), None)
            .await
            .status(),
        401
    );

    // Operational endpoints exist.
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
