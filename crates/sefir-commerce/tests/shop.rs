//! End-to-end tests against a real PostgreSQL database.
//!
//! They run when `DATABASE_URL` points at a disposable database and skip
//! otherwise (CI provides one). Every test creates its own users and products,
//! so the tests can share one database and run in parallel.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use futures_util::future::join_all;
use sefir::prelude::*;
use sefir::test::{TestClient, TestResponse};
use sefir_commerce::money::{Currency, Money};
use sefir_commerce::payment::{MockPaymentProvider, SIGNATURE_HEADER};
use sefir_commerce::pricing::{TaxMode, TaxRate};
use sefir_commerce::{CommerceConfig, CommerceError, CommerceService, install};
use serde_json::{Value, json};
use uuid::Uuid;

const SECRET: &str = "0123456789abcdef0123456789abcdef";
const HOST: &str = "127.0.0.1:3000";

struct Shop {
    client: TestClient,
    service: CommerceService,
    provider: MockPaymentProvider,
    admin_key: String,
    alice_key: String,
    bob_key: String,
}

fn database_url() -> Option<String> {
    std::env::var("DATABASE_URL")
        .ok()
        .filter(|url| !url.is_empty())
}

async fn shop_with(config: CommerceConfig) -> Option<Shop> {
    let url = database_url()?;
    let db = Database::connect(&url).await.expect("database");
    let provider = MockPaymentProvider::new(Secret::new(SECRET.to_owned())).expect("provider");
    let service = CommerceService::new(db, config, Arc::new(provider.clone())).expect("service");
    service.migrate().await.expect("schema");

    let api_keys = ApiKeyManager::in_memory();
    let tag = Uuid::new_v4().simple().to_string();
    let admin_key = api_keys
        .issue(format!("admin-{tag}"), vec!["admin".to_owned()], vec![])
        .await
        .unwrap()
        .key;
    let alice_key = api_keys
        .issue(format!("alice-{tag}"), vec!["member".to_owned()], vec![])
        .await
        .unwrap()
        .key;
    let bob_key = api_keys
        .issue(format!("bob-{tag}"), vec!["member".to_owned()], vec![])
        .await
        .unwrap()
        .key;
    let app = install(
        App::new()
            .security(Security::new().allowed_hosts([HOST]))
            .idempotency(Idempotency::in_memory(IdempotencyConfig::default()))
            .auth(AuthService::new().with_api_keys(api_keys)),
        service.clone(),
    );
    Some(Shop {
        client: TestClient::new(app),
        service,
        provider,
        admin_key,
        alice_key,
        bob_key,
    })
}

async fn shop() -> Option<Shop> {
    shop_with(CommerceConfig::new(Currency::Try)).await
}

fn address() -> Value {
    json!({"name":"Ada Lovelace","line1":"1 Analytical St","city":"London","postal_code":"N1 9GU","country":"GB"})
}

fn checkout_body() -> Value {
    json!({"email":"ada@example.com","shipping":address()})
}

impl Shop {
    async fn call(
        &self,
        method: &str,
        path: &str,
        key: Option<&str>,
        body: Option<Value>,
        idem: Option<&str>,
    ) -> TestResponse {
        let mut request = match method {
            "GET" => self.client.get(path),
            "POST" => self.client.post(path),
            "PUT" => self.client.put(path),
            "PATCH" => self.client.patch(path),
            "DELETE" => self.client.delete(path),
            other => panic!("method {other}"),
        };
        request = request.header("host", HOST);
        if let Some(key) = key {
            request = request.bearer(key);
        }
        if let Some(idem) = idem {
            request = request.header("idempotency-key", idem);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        request.send().await
    }

    async fn admin(&self, method: &str, path: &str, body: Option<Value>) -> TestResponse {
        self.call(method, path, Some(&self.admin_key), body, None)
            .await
    }

    async fn product(&self, price_minor: i64, stock: i32) -> Value {
        let sku = format!("SKU-{}", Uuid::new_v4().simple());
        let response = self
            .admin(
                "POST",
                "/shop/admin/products",
                Some(json!({
                    "sku": sku, "name": "Test product",
                    "price": {"amount_minor": price_minor, "currency": "TRY"},
                    "initial_stock": stock,
                })),
            )
            .await;
        assert_eq!(response.status(), 201, "{}", response.text());
        response.json()
    }

    async fn add(&self, key: &str, product: &Value, quantity: u32) -> TestResponse {
        let path = format!("/shop/cart/items/{}", product["id"].as_str().unwrap());
        self.call(
            "PUT",
            &path,
            Some(key),
            Some(json!({"quantity": quantity})),
            None,
        )
        .await
    }

    async fn checkout(&self, key: &str) -> TestResponse {
        self.call(
            "POST",
            "/shop/checkout",
            Some(key),
            Some(checkout_body()),
            None,
        )
        .await
    }

    async fn stock(&self, product: &Value) -> (i64, i64) {
        let path = format!("/shop/admin/products/{}", product["id"].as_str().unwrap());
        let body: Value = self.admin("GET", &path, None).await.json();
        (
            body["stock_on_hand"].as_i64().unwrap(),
            body["stock_reserved"].as_i64().unwrap(),
        )
    }

    async fn order_status(&self, order_id: &str) -> String {
        let body: Value = self
            .admin("GET", &format!("/shop/admin/orders/{order_id}"), None)
            .await
            .json();
        body["status"].as_str().unwrap().to_owned()
    }

    async fn webhook(&self, body: &Value, at: SystemTime) -> TestResponse {
        let bytes = serde_json::to_vec(body).unwrap();
        let signature = self.provider.sign(&bytes, at).unwrap();
        self.client
            .post("/shop/webhooks/payments")
            .header("host", HOST)
            .header(SIGNATURE_HEADER, &signature)
            .header("content-type", "application/json")
            .body(bytes)
            .send()
            .await
    }

    async fn pay(&self, order: &Value, key: &str) -> Value {
        let path = format!("/shop/orders/{}/pay", order["id"].as_str().unwrap());
        let response = self.call("POST", &path, Some(key), None, None).await;
        assert_eq!(response.status(), 200, "{}", response.text());
        response.json()
    }

    fn succeeded(event: &str, intent: &Value, amount: i64) -> Value {
        json!({"id": unique(event), "type": "payment.succeeded",
               "provider_ref": intent["provider_ref"], "amount_minor": amount, "currency": "TRY"})
    }
}

/// Webhook event ids are remembered across runs, so tests must not reuse them.
fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::new_v4().simple())
}

macro_rules! shop_or_skip {
    () => {
        match shop().await {
            Some(shop) => shop,
            None => {
                eprintln!("skipping: DATABASE_URL is not set");
                return;
            }
        }
    };
}

#[tokio::test]
async fn catalog_is_admin_only_to_write_and_public_to_read() {
    let shop = shop_or_skip!();
    let product = shop.product(1_999, 5).await;
    let id = product["id"].as_str().unwrap();

    let anonymous = shop
        .call("POST", "/shop/admin/products", None, Some(json!({})), None)
        .await;
    assert_eq!(anonymous.status(), 401);
    let customer = shop
        .call(
            "POST",
            "/shop/admin/products",
            Some(&shop.alice_key),
            Some(json!({"sku":"X","name":"X","price":{"amount_minor":1,"currency":"TRY"}})),
            None,
        )
        .await;
    assert_eq!(customer.status(), 403);
    assert_eq!(customer.json::<Value>()["code"], "forbidden");

    let public = shop
        .call("GET", &format!("/shop/products/{id}"), None, None, None)
        .await;
    assert_eq!(public.status(), 200);
    let body: Value = public.json();
    assert_eq!(body["in_stock"], true);
    assert!(
        body.get("stock_on_hand").is_none(),
        "shoppers must not see stock levels"
    );
    assert!(body.get("stock_reserved").is_none());

    shop.admin(
        "PATCH",
        &format!("/shop/admin/products/{id}"),
        Some(json!({"active": false})),
    )
    .await;
    let hidden = shop
        .call("GET", &format!("/shop/products/{id}"), None, None, None)
        .await;
    assert_eq!(hidden.status(), 404);
    assert_eq!(
        shop.admin("GET", &format!("/shop/admin/products/{id}"), None)
            .await
            .status(),
        200
    );
}

#[tokio::test]
async fn product_validation_and_duplicate_skus() {
    let shop = shop_or_skip!();
    let product = shop.product(500, 1).await;
    let duplicate = shop
        .admin(
            "POST",
            "/shop/admin/products",
            Some(json!({
            "sku": product["sku"], "name": "Other",
            "price": {"amount_minor": 1, "currency": "TRY"}})),
        )
        .await;
    assert_eq!(duplicate.status(), 409);
    assert_eq!(duplicate.json::<Value>()["code"], "sku_taken");

    for bad in [
        json!({"sku":"has space","name":"A","price":{"amount_minor":1,"currency":"TRY"}}),
        json!({"sku":"A","name":"A","price":{"amount_minor":-5,"currency":"TRY"}}),
        json!({"sku":"A","name":"A","price":{"amount_minor":1,"currency":"USD"}}),
        json!({"sku":"A","name":"A","price":{"amount_minor":1,"currency":"TRY"},"initial_stock":-1}),
        json!({"sku":"A","name":"A","price":{"amount_minor":1,"currency":"TRY"},"surprise":1}),
    ] {
        let response = shop
            .admin("POST", "/shop/admin/products", Some(bad.clone()))
            .await;
        assert!(
            matches!(response.status(), 400 | 422),
            "{bad}: {}",
            response.text()
        );
    }
}

#[tokio::test]
async fn carts_are_private_priced_and_bounded() {
    let shop = shop_or_skip!();
    let product = shop.product(1_000, 3).await;
    let cart: Value = shop.add(&shop.alice_key, &product, 2).await.json();
    assert_eq!(cart["lines"][0]["quantity"], 2);
    assert_eq!(cart["totals"]["gross"]["amount_minor"], 2_000);
    assert!(cart["lines"][0]["issue"].is_null());

    let bobs: Value = shop
        .call("GET", "/shop/cart", Some(&shop.bob_key), None, None)
        .await
        .json();
    assert!(
        bobs["lines"].as_array().unwrap().is_empty(),
        "carts must not leak between users"
    );

    let over: Value = shop.add(&shop.alice_key, &product, 4).await.json();
    assert_eq!(over["lines"][0]["issue"], "insufficient_stock");
    assert_eq!(
        over["totals"]["gross"]["amount_minor"], 0,
        "unbuyable lines are excluded"
    );

    assert_eq!(shop.add(&shop.alice_key, &product, 0).await.status(), 422);
    assert_eq!(
        shop.add(&shop.alice_key, &product, 1_001).await.status(),
        422
    );
    let missing = json!({"id": Uuid::new_v4().to_string()});
    assert_eq!(shop.add(&shop.alice_key, &missing, 1).await.status(), 404);

    let removed = shop
        .call(
            "DELETE",
            &format!("/shop/cart/items/{}", product["id"].as_str().unwrap()),
            Some(&shop.alice_key),
            None,
            None,
        )
        .await;
    assert_eq!(removed.status(), 200);
    assert!(
        removed.json::<Value>()["lines"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn checkout_snapshots_prices_and_reserves_stock() {
    let shop = shop_or_skip!();
    let product = shop.product(1_200, 10).await;
    shop.add(&shop.alice_key, &product, 3).await;
    let response = shop.checkout(&shop.alice_key).await;
    assert_eq!(response.status(), 201, "{}", response.text());
    let order: Value = response.json();
    assert_eq!(order["status"], "pending_payment");
    assert!(order["number"].as_str().unwrap().starts_with("ORD-"));
    assert_eq!(order["totals"]["gross"]["amount_minor"], 3_600);
    assert_eq!(order["lines"][0]["unit_price"]["amount_minor"], 1_200);
    assert_eq!(shop.stock(&product).await, (10, 3));

    // A later price change must not alter the placed order.
    let id = product["id"].as_str().unwrap();
    shop.admin(
        "PATCH",
        &format!("/shop/admin/products/{id}"),
        Some(json!({"price": {"amount_minor": 9_999, "currency": "TRY"}})),
    )
    .await;
    let again: Value = shop
        .call(
            "GET",
            &format!("/shop/orders/{}", order["id"].as_str().unwrap()),
            Some(&shop.alice_key),
            None,
            None,
        )
        .await
        .json();
    assert_eq!(again["totals"]["gross"]["amount_minor"], 3_600);
    assert_eq!(again["lines"][0]["unit_price"]["amount_minor"], 1_200);

    let cart: Value = shop
        .call("GET", "/shop/cart", Some(&shop.alice_key), None, None)
        .await
        .json();
    assert!(
        cart["lines"].as_array().unwrap().is_empty(),
        "checkout empties the cart"
    );

    let empty = shop.checkout(&shop.alice_key).await;
    assert_eq!(empty.status(), 409);
    assert_eq!(empty.json::<Value>()["code"], "cart_empty");
}

#[tokio::test]
async fn orders_belong_to_their_owner() {
    let shop = shop_or_skip!();
    let product = shop.product(500, 5).await;
    shop.add(&shop.alice_key, &product, 1).await;
    let order: Value = shop.checkout(&shop.alice_key).await.json();
    let id = order["id"].as_str().unwrap();

    for (method, path) in [
        ("GET", format!("/shop/orders/{id}")),
        ("POST", format!("/shop/orders/{id}/cancel")),
        ("POST", format!("/shop/orders/{id}/pay")),
    ] {
        let response = shop
            .call(method, &path, Some(&shop.bob_key), None, None)
            .await;
        assert_eq!(
            response.status(),
            404,
            "{method} {path} must not reveal other users' orders"
        );
    }
    let bobs: Value = shop
        .call("GET", "/shop/orders", Some(&shop.bob_key), None, None)
        .await
        .json();
    assert!(
        bobs["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["id"] != order["id"])
    );
    let alices: Value = shop
        .call("GET", "/shop/orders", Some(&shop.alice_key), None, None)
        .await
        .json();
    assert!(
        alices["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["id"] == order["id"])
    );

    assert_eq!(
        shop.call(
            "GET",
            &format!("/shop/admin/orders/{id}"),
            Some(&shop.alice_key),
            None,
            None
        )
        .await
        .status(),
        403
    );
    assert_eq!(
        shop.call("GET", "/shop/orders", None, None, None)
            .await
            .status(),
        401
    );
}

#[tokio::test]
async fn concurrent_checkouts_never_oversell() {
    let shop = shop_or_skip!();
    let product = shop.product(100, 5).await;
    let keys = [shop.alice_key.clone(), shop.bob_key.clone()];
    for key in &keys {
        shop.add(key, &product, 3).await;
    }
    let results = join_all(keys.iter().map(|key| shop.checkout(key))).await;
    let created = results.iter().filter(|r| r.status() == 201).count();
    let conflicts = results.iter().filter(|r| r.status() == 409).count();
    assert_eq!(
        (created, conflicts),
        (1, 1),
        "exactly one of two 3-unit orders fits in stock 5"
    );
    assert_eq!(shop.stock(&product).await, (5, 3));
}

#[tokio::test]
async fn parallel_service_checkouts_respect_stock_limits() {
    let Some(shop) = shop().await else { return };
    let product = shop.product(100, 7).await;
    let product_id: Uuid = product["id"].as_str().unwrap().parse().unwrap();
    let owners: Vec<String> = (0..20)
        .map(|n| format!("racer-{n}-{}", Uuid::new_v4().simple()))
        .collect();
    for owner in &owners {
        shop.service
            .set_quantity(owner, product_id, 2)
            .await
            .unwrap();
    }
    let request = || sefir_commerce::models::CheckoutRequest {
        email: "r@example.com".to_owned(),
        shipping: serde_json::from_value(address()).unwrap(),
    };
    let results = join_all(
        owners
            .iter()
            .map(|owner| shop.service.checkout(owner, request())),
    )
    .await;
    let ok = results.iter().filter(|r| r.is_ok()).count();
    assert_eq!(ok, 3, "7 units fit three 2-unit orders");
    for result in results.iter().filter(|r| r.is_err()) {
        assert!(
            matches!(result, Err(CommerceError::OutOfStock(_))),
            "{result:?}"
        );
    }
    assert_eq!(shop.stock(&product).await, (7, 6));
}

#[tokio::test]
async fn paying_commits_stock_and_is_idempotent() {
    let shop = shop_or_skip!();
    let product = shop.product(2_000, 4).await;
    shop.add(&shop.alice_key, &product, 2).await;
    let order: Value = shop.checkout(&shop.alice_key).await.json();
    let intent = shop.pay(&order, &shop.alice_key).await;
    assert_eq!(intent["amount"]["amount_minor"], 4_000);
    assert_eq!(intent["test_mode"], true);

    let event = Shop::succeeded("evt_pay_1", &intent, 4_000);
    let first = shop.webhook(&event, SystemTime::now()).await;
    assert_eq!(first.status(), 200, "{}", first.text());
    assert_eq!(first.json::<Value>()["status"], "paid");
    assert_eq!(
        shop.order_status(order["id"].as_str().unwrap()).await,
        "paid"
    );
    assert_eq!(
        shop.stock(&product).await,
        (2, 0),
        "stock is committed, reservation cleared"
    );

    let replay = shop.webhook(&event, SystemTime::now()).await;
    assert_eq!(replay.json::<Value>()["status"], "duplicate");
    let other_id = Shop::succeeded("evt_pay_2", &intent, 4_000);
    let again = shop.webhook(&other_id, SystemTime::now()).await;
    assert_eq!(
        again.json::<Value>()["status"],
        "ignored",
        "a second success must not double-commit"
    );
    assert_eq!(shop.stock(&product).await, (2, 0));

    let paid_again = shop
        .call(
            "POST",
            &format!("/shop/orders/{}/pay", order["id"].as_str().unwrap()),
            Some(&shop.alice_key),
            None,
            None,
        )
        .await;
    assert_eq!(paid_again.status(), 409);
    assert_eq!(paid_again.json::<Value>()["code"], "order_not_payable");
}

#[tokio::test]
async fn webhooks_are_authenticated_and_replay_resistant() {
    let shop = shop_or_skip!();
    let product = shop.product(100, 2).await;
    shop.add(&shop.alice_key, &product, 1).await;
    let order: Value = shop.checkout(&shop.alice_key).await.json();
    let intent = shop.pay(&order, &shop.alice_key).await;
    let event = Shop::succeeded("evt_auth", &intent, 100);

    let unsigned = shop
        .client
        .post("/shop/webhooks/payments")
        .header("host", HOST)
        .json(&event)
        .send()
        .await;
    assert_eq!(unsigned.status(), 401);
    let stale = shop
        .webhook(&event, SystemTime::now() - Duration::from_secs(3_600))
        .await;
    assert_eq!(stale.status(), 401);
    let forged = shop
        .client
        .post("/shop/webhooks/payments")
        .header("host", HOST)
        .header(SIGNATURE_HEADER, "t=1,v1=00")
        .json(&event)
        .send()
        .await;
    assert_eq!(forged.status(), 401);
    assert_eq!(
        shop.order_status(order["id"].as_str().unwrap()).await,
        "pending_payment"
    );

    let unknown = shop
        .webhook(&json!({"id":unique("evt_unknown"),"type":"payment.succeeded","provider_ref":"nope","amount_minor":1,"currency":"TRY"}), SystemTime::now())
        .await;
    assert_eq!(unknown.status(), 404, "providers retry unknown payments");
    let garbage = {
        let bytes = b"{not json".to_vec();
        let signature = shop.provider.sign(&bytes, SystemTime::now()).unwrap();
        shop.client
            .post("/shop/webhooks/payments")
            .header("host", HOST)
            .header(SIGNATURE_HEADER, &signature)
            .body(bytes)
            .send()
            .await
    };
    assert_eq!(garbage.status(), 400);
    assert_eq!(
        shop.order_status(order["id"].as_str().unwrap()).await,
        "pending_payment"
    );
}

#[tokio::test]
async fn wrong_amounts_and_late_payments_are_flagged_for_refund() {
    let shop = shop_or_skip!();
    let product = shop.product(1_000, 3).await;

    shop.add(&shop.alice_key, &product, 1).await;
    let order: Value = shop.checkout(&shop.alice_key).await.json();
    let intent = shop.pay(&order, &shop.alice_key).await;
    let short = shop
        .webhook(&Shop::succeeded("evt_short", &intent, 1), SystemTime::now())
        .await;
    assert_eq!(short.json::<Value>()["status"], "refund_required");
    assert_eq!(
        shop.order_status(order["id"].as_str().unwrap()).await,
        "pending_payment"
    );
    let flagged: Value = shop
        .admin(
            "GET",
            &format!("/shop/admin/orders/{}", order["id"].as_str().unwrap()),
            None,
        )
        .await
        .json();
    assert_eq!(flagged["needs_refund"], true);

    shop.add(&shop.bob_key, &product, 1).await;
    let second: Value = shop.checkout(&shop.bob_key).await.json();
    let second_intent = shop.pay(&second, &shop.bob_key).await;
    let cancel = shop
        .call(
            "POST",
            &format!("/shop/orders/{}/cancel", second["id"].as_str().unwrap()),
            Some(&shop.bob_key),
            None,
            None,
        )
        .await;
    assert_eq!(cancel.status(), 200);
    let late = shop
        .webhook(
            &Shop::succeeded("evt_late", &second_intent, 1_000),
            SystemTime::now(),
        )
        .await;
    assert_eq!(late.json::<Value>()["status"], "refund_required");
    assert_eq!(
        shop.order_status(second["id"].as_str().unwrap()).await,
        "cancelled"
    );
    let (on_hand, _) = shop.stock(&product).await;
    assert_eq!(on_hand, 3, "a rejected payment must not consume stock");
}

#[tokio::test]
async fn failed_payments_can_be_retried() {
    let shop = shop_or_skip!();
    let product = shop.product(300, 2).await;
    shop.add(&shop.alice_key, &product, 1).await;
    let order: Value = shop.checkout(&shop.alice_key).await.json();
    let first = shop.pay(&order, &shop.alice_key).await;
    let failed = json!({"id":unique("evt_fail"),"type":"payment.failed","provider_ref":first["provider_ref"],"amount_minor":300,"currency":"TRY"});
    assert_eq!(
        shop.webhook(&failed, SystemTime::now())
            .await
            .json::<Value>()["status"],
        "recorded"
    );
    assert_eq!(
        shop.order_status(order["id"].as_str().unwrap()).await,
        "pending_payment"
    );

    let retry = shop.pay(&order, &shop.alice_key).await;
    assert_ne!(retry["provider_ref"], first["provider_ref"]);
    let paid = shop
        .webhook(
            &Shop::succeeded("evt_retry", &retry, 300),
            SystemTime::now(),
        )
        .await;
    assert_eq!(paid.json::<Value>()["status"], "paid");
}

#[tokio::test]
async fn cancelling_releases_stock_and_only_unpaid_orders_cancel() {
    let shop = shop_or_skip!();
    let product = shop.product(100, 5).await;
    shop.add(&shop.alice_key, &product, 4).await;
    let order: Value = shop.checkout(&shop.alice_key).await.json();
    let id = order["id"].as_str().unwrap();
    assert_eq!(shop.stock(&product).await, (5, 4));

    let cancelled = shop
        .call(
            "POST",
            &format!("/shop/orders/{id}/cancel"),
            Some(&shop.alice_key),
            None,
            None,
        )
        .await;
    assert_eq!(cancelled.status(), 200);
    assert_eq!(cancelled.json::<Value>()["status"], "cancelled");
    assert_eq!(shop.stock(&product).await, (5, 0));
    let twice = shop
        .call(
            "POST",
            &format!("/shop/orders/{id}/cancel"),
            Some(&shop.alice_key),
            None,
            None,
        )
        .await;
    assert_eq!(twice.status(), 409);
    assert_eq!(twice.json::<Value>()["code"], "invalid_order_state");

    shop.add(&shop.alice_key, &product, 1).await;
    let paid_order: Value = shop.checkout(&shop.alice_key).await.json();
    let intent = shop.pay(&paid_order, &shop.alice_key).await;
    shop.webhook(
        &Shop::succeeded("evt_cancel_paid", &intent, 100),
        SystemTime::now(),
    )
    .await;
    let denied = shop
        .call(
            "POST",
            &format!("/shop/orders/{}/cancel", paid_order["id"].as_str().unwrap()),
            Some(&shop.alice_key),
            None,
            None,
        )
        .await;
    assert_eq!(
        denied.status(),
        409,
        "paid orders need a refund flow, not a cancel"
    );
}

#[tokio::test]
async fn fulfilment_follows_the_state_machine() {
    let shop = shop_or_skip!();
    let product = shop.product(100, 2).await;
    shop.add(&shop.alice_key, &product, 1).await;
    let order: Value = shop.checkout(&shop.alice_key).await.json();
    let id = order["id"].as_str().unwrap();

    assert_eq!(
        shop.admin("POST", &format!("/shop/admin/orders/{id}/ship"), None)
            .await
            .status(),
        409
    );
    let intent = shop.pay(&order, &shop.alice_key).await;
    shop.webhook(
        &Shop::succeeded("evt_ship", &intent, 100),
        SystemTime::now(),
    )
    .await;
    assert_eq!(
        shop.admin("POST", &format!("/shop/admin/orders/{id}/deliver"), None)
            .await
            .status(),
        409
    );
    let shipped = shop
        .admin("POST", &format!("/shop/admin/orders/{id}/ship"), None)
        .await;
    assert_eq!(shipped.status(), 200);
    assert!(shipped.json::<Value>()["shipped_at"].is_string());
    assert_eq!(
        shop.admin("POST", &format!("/shop/admin/orders/{id}/ship"), None)
            .await
            .status(),
        409
    );
    let delivered = shop
        .admin("POST", &format!("/shop/admin/orders/{id}/deliver"), None)
        .await;
    assert_eq!(delivered.json::<Value>()["status"], "delivered");
    assert_eq!(
        shop.call(
            "POST",
            &format!("/shop/admin/orders/{id}/ship"),
            Some(&shop.alice_key),
            None,
            None
        )
        .await
        .status(),
        403
    );
}

#[tokio::test]
async fn expired_reservations_release_stock() {
    let config = CommerceConfig::new(Currency::Try).reservation_ttl(Duration::from_secs(60));
    let Some(shop) = shop_with(config).await else {
        return;
    };
    let product = shop.product(100, 5).await;
    shop.add(&shop.alice_key, &product, 5).await;
    let order: Value = shop.checkout(&shop.alice_key).await.json();
    let id = order["id"].as_str().unwrap();
    assert_eq!(shop.stock(&product).await, (5, 5));

    // Nothing is due yet.
    assert_eq!(shop.service.expire_reservations(500).await.unwrap(), 0);
    // Age the reservation in the database instead of sleeping.
    let url = database_url().unwrap();
    let db = Database::connect(&url).await.unwrap();
    use sefir::sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
    db.connection()
        .execute(Statement::from_sql_and_values(
            DatabaseBackend::Postgres,
            "UPDATE sefir_commerce_orders SET reservation_expires_at = NOW() - INTERVAL '1 second' WHERE id = $1::uuid",
            vec![id.into()],
        ))
        .await
        .unwrap();

    let pay = shop
        .call(
            "POST",
            &format!("/shop/orders/{id}/pay"),
            Some(&shop.alice_key),
            None,
            None,
        )
        .await;
    assert_eq!(pay.status(), 409);
    assert_eq!(pay.json::<Value>()["code"], "order_expired");

    assert!(shop.service.expire_reservations(500).await.unwrap() >= 1);
    assert_eq!(shop.order_status(id).await, "cancelled");
    assert_eq!(shop.stock(&product).await, (5, 0));
}

#[tokio::test]
async fn stock_cannot_drop_below_reserved_quantity() {
    let shop = shop_or_skip!();
    let product = shop.product(100, 5).await;
    let id = product["id"].as_str().unwrap();
    shop.add(&shop.alice_key, &product, 4).await;
    shop.checkout(&shop.alice_key).await;

    let too_far = shop
        .admin(
            "POST",
            &format!("/shop/admin/products/{id}/stock"),
            Some(json!({"delta": -2})),
        )
        .await;
    assert_eq!(too_far.status(), 409);
    assert_eq!(too_far.json::<Value>()["code"], "stock_below_reserved");
    let fine = shop
        .admin(
            "POST",
            &format!("/shop/admin/products/{id}/stock"),
            Some(json!({"delta": -1})),
        )
        .await;
    assert_eq!(fine.status(), 200);
    assert_eq!(fine.json::<Value>()["available"], 0);
    assert_eq!(
        shop.admin(
            "POST",
            &format!("/shop/admin/products/{id}/stock"),
            Some(json!({"delta": 0}))
        )
        .await
        .status(),
        422
    );
    let huge = shop
        .admin(
            "POST",
            &format!("/shop/admin/products/{id}/stock"),
            Some(json!({"delta": 1_000_000_000})),
        )
        .await;
    assert_eq!(huge.status(), 422);
    let missing = shop
        .admin(
            "POST",
            &format!("/shop/admin/products/{}/stock", Uuid::new_v4()),
            Some(json!({"delta": 1})),
        )
        .await;
    assert_eq!(missing.status(), 404);
}

#[tokio::test]
async fn deactivated_products_block_checkout() {
    let shop = shop_or_skip!();
    let product = shop.product(100, 5).await;
    shop.add(&shop.alice_key, &product, 1).await;
    let id = product["id"].as_str().unwrap();
    shop.admin(
        "PATCH",
        &format!("/shop/admin/products/{id}"),
        Some(json!({"active": false})),
    )
    .await;
    let cart: Value = shop
        .call("GET", "/shop/cart", Some(&shop.alice_key), None, None)
        .await
        .json();
    assert_eq!(cart["lines"][0]["issue"], "inactive");
    let blocked = shop.checkout(&shop.alice_key).await;
    assert_eq!(blocked.status(), 409);
    assert_eq!(blocked.json::<Value>()["code"], "product_unavailable");
    assert_eq!(shop.stock(&product).await, (5, 0));
}

#[tokio::test]
async fn checkout_is_replay_safe_with_an_idempotency_key() {
    let shop = shop_or_skip!();
    let product = shop.product(100, 5).await;
    shop.add(&shop.alice_key, &product, 2).await;
    let key = format!("checkout-{}", Uuid::new_v4().simple());
    let first = shop
        .call(
            "POST",
            "/shop/checkout",
            Some(&shop.alice_key),
            Some(checkout_body()),
            Some(&key),
        )
        .await;
    assert_eq!(first.status(), 201);
    let replay = shop
        .call(
            "POST",
            "/shop/checkout",
            Some(&shop.alice_key),
            Some(checkout_body()),
            Some(&key),
        )
        .await;
    assert_eq!(replay.status(), 201);
    assert_eq!(replay.header("x-idempotency-replayed"), Some("true"));
    assert_eq!(first.json::<Value>()["id"], replay.json::<Value>()["id"]);
    assert_eq!(
        shop.stock(&product).await,
        (5, 2),
        "the replay must not reserve stock twice"
    );
}

#[tokio::test]
async fn listings_paginate_without_gaps_or_duplicates() {
    let shop = shop_or_skip!();
    let mut created = Vec::new();
    for _ in 0..5 {
        created.push(
            shop.product(100, 1).await["id"]
                .as_str()
                .unwrap()
                .to_owned(),
        );
    }
    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..200 {
        let mut path = "/shop/admin/products?limit=2".to_owned();
        if let Some(cursor) = &cursor {
            path.push_str(&format!("&cursor={cursor}"));
        }
        let page: Value = shop.admin("GET", &path, None).await.json();
        let items = page["items"].as_array().unwrap();
        assert!(items.len() <= 2);
        seen.extend(
            items
                .iter()
                .map(|item| item["id"].as_str().unwrap().to_owned()),
        );
        match page["next_cursor"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => break,
        }
    }
    let mut unique = seen.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), seen.len(), "no duplicates across pages");
    for id in &created {
        assert!(seen.contains(id), "every product appears exactly once");
    }
    assert_eq!(
        shop.admin("GET", "/shop/admin/products?limit=0", None)
            .await
            .status(),
        400
    );
    assert_eq!(
        shop.admin("GET", "/shop/admin/products?limit=101", None)
            .await
            .status(),
        400
    );
    assert_eq!(
        shop.admin("GET", "/shop/admin/products?cursor=garbage", None)
            .await
            .status(),
        400
    );
}

#[tokio::test]
async fn checkout_input_is_validated_before_anything_changes() {
    let shop = shop_or_skip!();
    let product = shop.product(100, 5).await;
    shop.add(&shop.alice_key, &product, 1).await;
    for body in [
        json!({"email":"nope","shipping":address()}),
        json!({"email":"a@example.com","shipping":{"name":"A","line1":"B","city":"C","postal_code":"1","country":"gb"}}),
        json!({"email":"a@example.com"}),
        json!({"email":"a@example.com","shipping":address(),"extra":1}),
    ] {
        let response = shop
            .call(
                "POST",
                "/shop/checkout",
                Some(&shop.alice_key),
                Some(body.clone()),
                None,
            )
            .await;
        assert!(
            matches!(response.status(), 400 | 422),
            "{body}: {}",
            response.status()
        );
    }
    assert_eq!(shop.stock(&product).await, (5, 0));
    let cart: Value = shop
        .call("GET", "/shop/cart", Some(&shop.alice_key), None, None)
        .await
        .json();
    assert_eq!(
        cart["lines"].as_array().unwrap().len(),
        1,
        "a rejected checkout keeps the cart"
    );
}

#[tokio::test]
async fn tax_inclusive_and_exclusive_totals_add_up() {
    let Some(inclusive) = shop_with(
        CommerceConfig::new(Currency::Try).default_tax_rate(TaxRate::from_bps(2_000).unwrap()),
    )
    .await
    else {
        return;
    };
    let product = inclusive.product(12_000, 5).await;
    inclusive.add(&inclusive.alice_key, &product, 1).await;
    let order: Value = inclusive.checkout(&inclusive.alice_key).await.json();
    assert_eq!(order["tax_mode"], "inclusive");
    assert_eq!(order["totals"]["gross"]["amount_minor"], 12_000);
    assert_eq!(order["totals"]["net"]["amount_minor"], 10_000);
    assert_eq!(order["totals"]["tax"]["amount_minor"], 2_000);

    let exclusive = shop_with(
        CommerceConfig::new(Currency::Try)
            .tax_mode(TaxMode::Exclusive)
            .default_tax_rate(TaxRate::from_bps(1_800).unwrap()),
    )
    .await
    .unwrap();
    let product = exclusive.product(10_000, 5).await;
    exclusive.add(&exclusive.alice_key, &product, 3).await;
    let order: Value = exclusive.checkout(&exclusive.alice_key).await.json();
    assert_eq!(order["totals"]["net"]["amount_minor"], 30_000);
    assert_eq!(order["totals"]["tax"]["amount_minor"], 5_400);
    assert_eq!(order["totals"]["gross"]["amount_minor"], 35_400);
    let lines: i64 = order["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["amounts"]["gross"]["amount_minor"].as_i64().unwrap())
        .sum();
    assert_eq!(
        lines, 35_400,
        "order totals equal the sum of the stored lines"
    );
}

#[tokio::test]
async fn money_in_responses_uses_minor_units_and_currency_codes() {
    let shop = shop_or_skip!();
    let product = shop.product(1_999, 1).await;
    assert_eq!(
        product["price"],
        json!({"amount_minor": 1_999, "currency": "TRY"})
    );
    assert_eq!(Money::new(1_999, Currency::Try).to_string(), "19.99 TRY");
}

#[tokio::test]
async fn schema_setup_is_safe_while_the_shop_is_busy() {
    let shop = shop_or_skip!();
    let product = shop.product(100, 50).await;
    let product_id: Uuid = product["id"].as_str().unwrap().parse().unwrap();
    let owners: Vec<String> = (0..8)
        .map(|n| format!("busy-{n}-{}", Uuid::new_v4().simple()))
        .collect();
    let work = join_all(owners.iter().map(|owner| async {
        shop.service
            .set_quantity(owner, product_id, 1)
            .await
            .unwrap();
        shop.service.cart(owner).await.unwrap();
    }));
    let migrations = join_all((0..8).map(|_| shop.service.migrate()));
    let (_, results) = tokio::join!(work, migrations);
    for result in results {
        result.expect("repeated migrations must not deadlock with traffic");
    }
}

#[tokio::test]
async fn old_webhook_event_records_can_be_purged() {
    let shop = shop_or_skip!();
    use sefir::sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
    let db = Database::connect(&database_url().unwrap()).await.unwrap();
    let event = unique("evt_purge");
    db.connection()
        .execute(Statement::from_sql_and_values(
            DatabaseBackend::Postgres,
            "INSERT INTO sefir_commerce_webhook_events (provider, event_id, received_at) \
             VALUES ('mock', $1, NOW() - INTERVAL '40 days')",
            vec![event.clone().into()],
        ))
        .await
        .unwrap();
    assert!(
        shop.service
            .purge_webhook_events(Duration::from_secs(1))
            .await
            .unwrap()
            >= 1,
        "retention below one day is raised to one day, so a 40-day-old record goes"
    );
    let left = db
        .connection()
        .query_one(Statement::from_sql_and_values(
            DatabaseBackend::Postgres,
            "SELECT COUNT(*)::bigint AS n FROM sefir_commerce_webhook_events WHERE event_id = $1",
            vec![event.into()],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(left.try_get::<i64>("", "n").unwrap(), 0);
}

#[tokio::test]
async fn idempotency_keys_are_not_shared_between_customers() {
    let shop = shop_or_skip!();
    let product = shop.product(100, 5).await;
    shop.add(&shop.alice_key, &product, 1).await;
    shop.add(&shop.bob_key, &product, 2).await;
    let key = format!("shared-{}", Uuid::new_v4().simple());
    let alice = shop
        .call(
            "POST",
            "/shop/checkout",
            Some(&shop.alice_key),
            Some(checkout_body()),
            Some(&key),
        )
        .await;
    let bob = shop
        .call(
            "POST",
            "/shop/checkout",
            Some(&shop.bob_key),
            Some(checkout_body()),
            Some(&key),
        )
        .await;
    assert_eq!((alice.status(), bob.status()), (201, 201));
    assert_ne!(
        alice.json::<Value>()["id"],
        bob.json::<Value>()["id"],
        "bob must never receive alice's order"
    );
    assert_eq!(bob.json::<Value>()["lines"][0]["quantity"], 2);
}
