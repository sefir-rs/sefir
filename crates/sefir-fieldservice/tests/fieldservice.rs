//! End-to-end tests against a real PostgreSQL database.
//!
//! They run when `DATABASE_URL` points at a disposable database and skip
//! otherwise (CI provides one). Every test creates its own accounts, services
//! and technicians, so the tests share one database and run in parallel.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::Arc;
use std::time::SystemTime;

use futures_util::future::join_all;
use sefir::prelude::*;
use sefir::sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
use sefir::test::{TestClient, TestResponse};
use sefir_commerce::money::Currency;
use sefir_commerce::payment::{MockPaymentProvider, SIGNATURE_HEADER};
use sefir_fieldservice::{FieldService, FieldServiceConfig, install};
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

const SECRET: &str = "0123456789abcdef0123456789abcdef";
const HOST: &str = "127.0.0.1:3000";

struct Fx {
    client: TestClient,
    service: FieldService,
    provider: MockPaymentProvider,
    db: Database,
    api_keys: ApiKeyManager,
    admin: String,
    alice: String,
    bob: String,
    tag: String,
}

fn url() -> Option<String> {
    std::env::var("DATABASE_URL").ok().filter(|u| !u.is_empty())
}

async fn fixture_with(config: FieldServiceConfig) -> Option<Fx> {
    let url = url()?;
    let db = Database::connect(&url).await.expect("database");
    let provider = MockPaymentProvider::new(Secret::new(SECRET.to_owned())).expect("provider");
    let service =
        FieldService::new(db.clone(), config, Arc::new(provider.clone())).expect("service");
    service.migrate().await.expect("schema");
    let api_keys = ApiKeyManager::in_memory();
    let tag = Uuid::new_v4().simple().to_string();
    let issue = |subject: String, role: &'static str| {
        let api_keys = api_keys.clone();
        async move {
            api_keys
                .issue(subject, vec![role.to_owned()], vec![])
                .await
                .unwrap()
                .key
        }
    };
    let admin = issue(format!("admin-{tag}"), "admin").await;
    let alice = issue(format!("alice-{tag}"), "customer").await;
    let bob = issue(format!("bob-{tag}"), "customer").await;
    let app = install(
        App::new()
            .security(Security::new().allowed_hosts([HOST]))
            .idempotency(Idempotency::in_memory(IdempotencyConfig::default()))
            .auth(AuthService::new().with_api_keys(api_keys.clone())),
        service.clone(),
    );
    Some(Fx {
        client: TestClient::new(app),
        service,
        provider,
        db,
        api_keys,
        admin,
        alice,
        bob,
        tag,
    })
}

async fn fixture() -> Option<Fx> {
    fixture_with(FieldServiceConfig::new(Currency::Try)).await
}

macro_rules! fx {
    () => {
        match fixture().await {
            Some(fx) => fx,
            None => {
                eprintln!("skipping: DATABASE_URL is not set");
                return;
            }
        }
    };
}

fn money(minor: i64) -> Value {
    json!({"amount_minor": minor, "currency": "TRY"})
}

fn window(from_now_minutes: i64, length_minutes: i64) -> (String, String) {
    let start = (OffsetDateTime::now_utc() + Duration::minutes(from_now_minutes))
        .replace_nanosecond(0)
        .unwrap();
    let end = start + Duration::minutes(length_minutes);
    (
        start.format(&Rfc3339).unwrap(),
        end.format(&Rfc3339).unwrap(),
    )
}

fn line(price: i64) -> Value {
    json!({"kind":"labor","description":"Repair work","quantity":1,"unit_price":money(price)})
}

struct Tech {
    id: String,
    key: String,
}

impl Fx {
    async fn call(
        &self,
        method: &str,
        path: &str,
        key: Option<&str>,
        body: Option<Value>,
    ) -> TestResponse {
        self.call_with(method, path, key, body, None).await
    }

    async fn call_with(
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
            other => panic!("method {other}"),
        }
        .header("host", HOST);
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

    async fn ok(&self, method: &str, path: &str, key: &str, body: Option<Value>) -> Value {
        let response = self.call(method, path, Some(key), body).await;
        assert!(
            response.status() < 300,
            "{method} {path} -> {} {}",
            response.status(),
            response.text()
        );
        response.json()
    }

    async fn create_service(&self, warranty_days: u32) -> Value {
        self.ok(
            "POST",
            "/service/admin/services",
            &self.admin.clone(),
            Some(json!({
            "name": format!("Boiler repair {}", self.tag), "default_price": money(50_000),
            "duration_minutes": 90, "warranty_days": warranty_days})),
        )
        .await
    }

    async fn technician(&self, service: &Value, base: Option<(f64, f64)>) -> Tech {
        let user = format!("tech-{}-{}", self.tag, Uuid::new_v4().simple());
        let mut body = json!({"user_id": user, "name": "Tech", "skills": [service["id"]]});
        if let Some((lat, lng)) = base {
            body["base"] = json!({"lat": lat, "lng": lng});
        }
        let created = self
            .ok(
                "POST",
                "/service/admin/technicians",
                &self.admin.clone(),
                Some(body),
            )
            .await;
        let key = self
            .api_keys
            .issue(user, vec!["technician".to_owned()], vec![])
            .await
            .unwrap()
            .key;
        Tech {
            id: created["id"].as_str().unwrap().to_owned(),
            key,
        }
    }

    async fn request(&self, key: &str, service: &Value, site: Option<(f64, f64)>) -> Value {
        let mut body =
            json!({"service_id": service["id"], "title": "Boiler leaks", "address": "1 Main St"});
        if let Some((lat, lng)) = site {
            body["site"] = json!({"lat": lat, "lng": lng});
        }
        self.ok("POST", "/service/requests", key, Some(body)).await
    }

    async fn approved(
        &self,
        customer: &str,
        service: &Value,
        price: i64,
        site: Option<(f64, f64)>,
    ) -> Value {
        let order = self.request(customer, service, site).await;
        let id = order["id"].as_str().unwrap();
        self.ok(
            "POST",
            &format!("/service/admin/orders/{id}/quote"),
            &self.admin.clone(),
            Some(json!({"lines":[line(price)]})),
        )
        .await;
        self.ok(
            "POST",
            &format!("/service/orders/{id}/quote/accept"),
            customer,
            None,
        )
        .await
    }

    async fn scheduled(
        &self,
        customer: &str,
        service: &Value,
        tech: &Tech,
        site: Option<(f64, f64)>,
    ) -> Value {
        let order = self.approved(customer, service, 10_000, site).await;
        let (start, end) = window(60, 120);
        self.schedule(order["id"].as_str().unwrap(), &tech.id, &start, &end)
            .await
    }

    async fn schedule(&self, order_id: &str, tech_id: &str, start: &str, end: &str) -> Value {
        self.ok(
            "POST",
            &format!("/service/admin/orders/{order_id}/schedule"),
            &self.admin.clone(),
            Some(json!({"technician_id": tech_id, "start": start, "end": end})),
        )
        .await
    }

    async fn completed(&self, customer: &str, service: &Value, tech: &Tech, price: i64) -> Value {
        let order = self.approved(customer, service, price, None).await;
        let id = order["id"].as_str().unwrap().to_owned();
        let (start, end) = window(60, 120);
        self.schedule(&id, &tech.id, &start, &end).await;
        self.ok(
            "POST",
            &format!("/service/tech/jobs/{id}/start"),
            &tech.key,
            None,
        )
        .await;
        self.ok(
            "POST",
            &format!("/service/tech/jobs/{id}/complete"),
            &tech.key,
            Some(json!({"summary":"Replaced the valve"})),
        )
        .await
    }

    async fn location(&self, order_id: &str, customer: &str) -> Value {
        self.ok(
            "GET",
            &format!("/service/orders/{order_id}/location"),
            customer,
            None,
        )
        .await
    }

    async fn execute(&self, sql: &str, values: Vec<sefir::sea_orm::Value>) {
        self.db
            .connection()
            .execute(Statement::from_sql_and_values(
                DatabaseBackend::Postgres,
                sql,
                values,
            ))
            .await
            .unwrap();
    }

    async fn webhook(&self, body: &Value) -> TestResponse {
        let bytes = serde_json::to_vec(body).unwrap();
        let signature = self.provider.sign(&bytes, SystemTime::now()).unwrap();
        self.client
            .post("/service/webhooks/payments")
            .header("host", HOST)
            .header(SIGNATURE_HEADER, &signature)
            .body(bytes)
            .send()
            .await
    }
}

fn paid_event(intent: &Value, amount: i64) -> Value {
    json!({"id": format!("evt-{}", Uuid::new_v4().simple()), "type": "payment.succeeded",
           "provider_ref": intent["provider_ref"], "amount_minor": amount, "currency": "TRY"})
}

// ------------------------------------------------------------- catalog & requests

#[tokio::test]
async fn the_catalog_is_public_to_read_and_admin_only_to_write() {
    let fx = fx!();
    let service = fx.create_service(30).await;
    let id = service["id"].as_str().unwrap();
    assert_eq!(
        fx.call("GET", &format!("/service/services/{id}"), None, None)
            .await
            .status(),
        200
    );
    assert_eq!(
        fx.call("POST", "/service/admin/services", None, Some(json!({})))
            .await
            .status(),
        401
    );
    let denied = fx
        .call(
            "POST",
            "/service/admin/services",
            Some(&fx.alice),
            Some(json!({
        "name":"x","default_price":money(1),"duration_minutes":30})),
        )
        .await;
    assert_eq!(denied.status(), 403);
    fx.ok(
        "PATCH",
        &format!("/service/admin/services/{id}"),
        &fx.admin.clone(),
        Some(json!({"active": false})),
    )
    .await;
    assert_eq!(
        fx.call("GET", &format!("/service/services/{id}"), None, None)
            .await
            .status(),
        404
    );
    let bad = fx
        .call(
            "POST",
            "/service/admin/services",
            Some(&fx.admin),
            Some(json!({
        "name":"x","default_price":{"amount_minor":1,"currency":"USD"},"duration_minutes":30})),
        )
        .await;
    assert_eq!(bad.status(), 422);
}

#[tokio::test]
async fn requests_are_validated_private_and_limited() {
    let mut config = FieldServiceConfig::new(Currency::Try);
    config.max_open_work_orders = 2;
    let Some(fx) = fixture_with(config).await else {
        return;
    };
    let service = fx.create_service(0).await;
    for bad in [
        json!({"service_id": service["id"], "title": " ", "address": "a"}),
        json!({"service_id": service["id"], "title": "t", "address": "a", "contact_phone": "abc"}),
        json!({"service_id": service["id"], "title": "t", "address": "a", "site": {"lat": 99, "lng": 0}}),
        json!({"service_id": service["id"], "title": "t", "address": "a", "extra": 1}),
        json!({"service_id": Uuid::new_v4(), "title": "t", "address": "a"}),
    ] {
        let status = fx
            .call(
                "POST",
                "/service/requests",
                Some(&fx.alice),
                Some(bad.clone()),
            )
            .await
            .status();
        assert!(matches!(status, 400 | 404 | 422), "{bad}: {status}");
    }
    let first = fx.request(&fx.alice, &service, None).await;
    fx.request(&fx.alice, &service, None).await;
    let limited = fx
        .call(
            "POST",
            "/service/requests",
            Some(&fx.alice),
            Some(json!({"service_id": service["id"], "title": "third", "address": "a"})),
        )
        .await;
    assert_eq!(limited.status(), 409);
    assert_eq!(limited.json::<Value>()["code"], "too_many_open_requests");

    let id = first["id"].as_str().unwrap();
    assert_eq!(
        fx.call("GET", &format!("/service/orders/{id}"), Some(&fx.bob), None)
            .await
            .status(),
        404
    );
    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/orders/{id}/cancel"),
            Some(&fx.bob),
            Some(json!({}))
        )
        .await
        .status(),
        404
    );
    let bobs: Value = fx.ok("GET", "/service/orders", &fx.bob.clone(), None).await;
    assert!(bobs["items"].as_array().unwrap().is_empty());
    let mine = fx
        .ok(
            "GET",
            &format!("/service/orders/{id}"),
            &fx.alice.clone(),
            None,
        )
        .await;
    assert!(
        mine["customer_id"].is_null(),
        "customers do not get the account id back"
    );
    let admin = fx
        .ok(
            "GET",
            &format!("/service/admin/orders/{id}"),
            &fx.admin.clone(),
            None,
        )
        .await;
    assert!(admin["customer_id"].is_string());
}

#[tokio::test]
async fn requests_are_replay_safe_with_an_idempotency_key() {
    let fx = fx!();
    let service = fx.create_service(0).await;
    let body = json!({"service_id": service["id"], "title": "Boiler", "address": "1 Main St"});
    let key = format!("req-{}", Uuid::new_v4().simple());
    let first = fx
        .call_with(
            "POST",
            "/service/requests",
            Some(&fx.alice),
            Some(body.clone()),
            Some(&key),
        )
        .await;
    let replay = fx
        .call_with(
            "POST",
            "/service/requests",
            Some(&fx.alice),
            Some(body.clone()),
            Some(&key),
        )
        .await;
    assert_eq!((first.status(), replay.status()), (201, 201));
    assert_eq!(replay.header("x-idempotency-replayed"), Some("true"));
    assert_eq!(first.json::<Value>()["id"], replay.json::<Value>()["id"]);
    let other = fx
        .call_with(
            "POST",
            "/service/requests",
            Some(&fx.bob),
            Some(body),
            Some(&key),
        )
        .await;
    assert_ne!(
        other.json::<Value>()["id"],
        first.json::<Value>()["id"],
        "keys are scoped per customer"
    );
}

// ------------------------------------------------------------------- quotes

#[tokio::test]
async fn quotes_move_the_order_through_the_state_machine() {
    let fx = fx!();
    let service = fx.create_service(0).await;
    let order = fx.request(&fx.alice, &service, None).await;
    let id = order["id"].as_str().unwrap();
    let admin = fx.admin.clone();

    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/orders/{id}/quote/accept"),
            Some(&fx.alice),
            None
        )
        .await
        .status(),
        409,
        "nothing to accept yet"
    );
    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/admin/orders/{id}/quote"),
            Some(&fx.alice),
            Some(json!({"lines":[line(1)]}))
        )
        .await
        .status(),
        403
    );
    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/admin/orders/{id}/quote"),
            Some(&admin),
            Some(json!({"lines":[]}))
        )
        .await
        .status(),
        422
    );

    let quoted = fx
        .ok(
            "POST",
            &format!("/service/admin/orders/{id}/quote"),
            &admin,
            Some(json!({"lines":[line(10_000), line(2_500)],"notes":"Parts included"})),
        )
        .await;
    assert_eq!(quoted["status"], "quoted");
    assert_eq!(quoted["quote"]["version"], 1);
    assert_eq!(quoted["quote"]["totals"]["gross"]["amount_minor"], 12_500);

    // Customers can reject; the company can quote again; the old quote is superseded.
    let rejected = fx
        .ok(
            "POST",
            &format!("/service/orders/{id}/quote/reject"),
            &fx.alice.clone(),
            None,
        )
        .await;
    assert_eq!(rejected["status"], "requested");
    let requoted = fx
        .ok(
            "POST",
            &format!("/service/admin/orders/{id}/quote"),
            &admin,
            Some(json!({"lines":[line(9_000)]})),
        )
        .await;
    assert_eq!(requoted["quote"]["version"], 2);
    let revised = fx
        .ok(
            "POST",
            &format!("/service/admin/orders/{id}/quote"),
            &admin,
            Some(json!({"lines":[line(8_000)]})),
        )
        .await;
    assert_eq!(
        revised["quote"]["version"], 3,
        "quoting a quoted order replaces the open quote"
    );

    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/orders/{id}/quote/accept"),
            Some(&fx.bob),
            None
        )
        .await
        .status(),
        404
    );
    let accepted = fx
        .ok(
            "POST",
            &format!("/service/orders/{id}/quote/accept"),
            &fx.alice.clone(),
            None,
        )
        .await;
    assert_eq!(accepted["status"], "approved");
    assert_eq!(accepted["quote"]["status"], "accepted");
    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/admin/orders/{id}/quote"),
            Some(&admin),
            Some(json!({"lines":[line(1)]}))
        )
        .await
        .status(),
        409,
        "no re-quoting after approval"
    );
    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/orders/{id}/quote/accept"),
            Some(&fx.alice),
            None
        )
        .await
        .status(),
        409
    );
}

#[tokio::test]
async fn expired_quotes_cannot_be_accepted() {
    let fx = fx!();
    let service = fx.create_service(0).await;
    let order = fx.request(&fx.alice, &service, None).await;
    let id = order["id"].as_str().unwrap();
    fx.ok(
        "POST",
        &format!("/service/admin/orders/{id}/quote"),
        &fx.admin.clone(),
        Some(json!({"lines":[line(100)]})),
    )
    .await;
    fx.execute("UPDATE sefir_fs_quotes SET valid_until = NOW() - INTERVAL '1 minute' WHERE work_order_id = $1::uuid", vec![id.into()]).await;
    let expired = fx
        .call(
            "POST",
            &format!("/service/orders/{id}/quote/accept"),
            Some(&fx.alice),
            None,
        )
        .await;
    assert_eq!(expired.status(), 409);
    assert_eq!(expired.json::<Value>()["code"], "quote_expired");
}

// --------------------------------------------------------------- scheduling

#[tokio::test]
async fn technicians_must_have_the_skill_and_be_free() {
    let fx = fx!();
    let service = fx.create_service(0).await;
    let other_service = fx.create_service(0).await;
    let skilled = fx.technician(&service, None).await;
    let unskilled = fx.technician(&other_service, None).await;
    let first = fx.approved(&fx.alice, &service, 1_000, None).await;
    let second = fx.approved(&fx.bob, &service, 1_000, None).await;
    let (start, end) = window(60, 120);
    let first_id = first["id"].as_str().unwrap();
    let second_id = second["id"].as_str().unwrap();

    let wrong = fx
        .call(
            "POST",
            &format!("/service/admin/orders/{first_id}/schedule"),
            Some(&fx.admin),
            Some(json!({"technician_id": unskilled.id, "start": start, "end": end})),
        )
        .await;
    assert_eq!(wrong.status(), 409);
    assert_eq!(wrong.json::<Value>()["code"], "technician_lacks_skill");

    let booked = fx.schedule(first_id, &skilled.id, &start, &end).await;
    assert_eq!(booked["status"], "scheduled");
    assert_eq!(booked["technician"]["id"], skilled.id.as_str());

    let (overlap_start, overlap_end) = window(90, 60);
    let clash = fx
        .call(
            "POST",
            &format!("/service/admin/orders/{second_id}/schedule"),
            Some(&fx.admin),
            Some(json!({"technician_id": skilled.id, "start": overlap_start, "end": overlap_end})),
        )
        .await;
    assert_eq!(clash.status(), 409);
    assert_eq!(clash.json::<Value>()["code"], "schedule_conflict");

    let (later_start, later_end) = window(180, 60);
    assert_eq!(
        fx.schedule(second_id, &skilled.id, &later_start, &later_end)
            .await["status"],
        "scheduled",
        "back-to-back is fine"
    );

    for (s, e) in [(window(-120, 60)), (window(60, 0)), (window(60, 13 * 60))] {
        let order = fx.approved(&fx.alice, &service, 1_000, None).await;
        let oid = order["id"].as_str().unwrap();
        let status = fx
            .call(
                "POST",
                &format!("/service/admin/orders/{oid}/schedule"),
                Some(&fx.admin),
                Some(json!({"technician_id": skilled.id, "start": s, "end": e})),
            )
            .await
            .status();
        assert_eq!(status, 422, "{s} {e}");
        fx.ok(
            "POST",
            &format!("/service/admin/orders/{oid}/cancel"),
            &fx.admin.clone(),
            Some(json!({})),
        )
        .await;
    }
}

#[tokio::test]
async fn two_dispatchers_cannot_double_book_a_technician() {
    let fx = fx!();
    let service = fx.create_service(0).await;
    let tech = fx.technician(&service, None).await;
    let mut ids = Vec::new();
    for key in [&fx.alice, &fx.bob] {
        ids.push(
            fx.approved(key, &service, 1_000, None).await["id"]
                .as_str()
                .unwrap()
                .to_owned(),
        );
    }
    let (start, end) = window(60, 120);
    let paths: Vec<String> = ids
        .iter()
        .map(|id| format!("/service/admin/orders/{id}/schedule"))
        .collect();
    let results = join_all(paths.iter().map(|path| {
        fx.call(
            "POST",
            path,
            Some(&fx.admin),
            Some(json!({"technician_id": tech.id, "start": start, "end": end})),
        )
    }))
    .await;
    let mut statuses: Vec<u16> = results.iter().map(TestResponse::status).collect();
    statuses.sort_unstable();
    assert_eq!(statuses, vec![200, 409], "exactly one booking wins");
}

#[tokio::test]
async fn suggestions_rank_free_and_near_technicians_first() {
    let fx = fx!();
    let service = fx.create_service(0).await;
    let site = (41.0082, 28.9784);
    let near = fx.technician(&service, Some((41.0100, 28.9800))).await;
    let far = fx.technician(&service, Some((39.9334, 32.8597))).await;
    let busy_near = fx.technician(&service, Some((41.0083, 28.9785))).await;
    let blocker = fx.approved(&fx.bob, &service, 100, None).await;
    let (start, end) = window(60, 120);
    fx.schedule(blocker["id"].as_str().unwrap(), &busy_near.id, &start, &end)
        .await;
    let order = fx.approved(&fx.alice, &service, 100, Some(site)).await;
    let id = order["id"].as_str().unwrap();
    let list = fx
        .ok(
            "GET",
            &format!(
                "/service/admin/orders/{id}/suggestions?start={}&end={}",
                urlenc(&start),
                urlenc(&end)
            ),
            &fx.admin.clone(),
            None,
        )
        .await;
    let names: Vec<&str> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["technician"]["id"].as_str().unwrap())
        .collect();
    let position = |tech: &Tech| names.iter().position(|id| *id == tech.id).unwrap();
    assert!(
        position(&near) < position(&far),
        "nearer first among free technicians"
    );
    assert!(
        position(&far) < position(&busy_near),
        "busy technicians come last even when closer"
    );
    let near_entry = &list.as_array().unwrap()[position(&near)];
    assert!(near_entry["distance_m"].as_u64().unwrap() < 500);
    assert_eq!(near_entry["free_in_window"], true);
    assert!(
        fx.call(
            "GET",
            &format!(
                "/service/admin/orders/{id}/suggestions?start={}",
                urlenc(&start)
            ),
            Some(&fx.admin),
            None
        )
        .await
        .status()
            >= 400,
        "half a window is rejected"
    );
}

fn urlenc(text: &str) -> String {
    text.replace('+', "%2B").replace(':', "%3A")
}

// ---------------------------------------------------------- technician role

#[tokio::test]
async fn technicians_see_only_their_jobs_and_never_prices_or_customer_accounts() {
    let fx = fx!();
    let service = fx.create_service(0).await;
    let tech = fx.technician(&service, None).await;
    let rival = fx.technician(&service, None).await;
    let order = fx.scheduled(&fx.alice, &service, &tech, None).await;
    let id = order["id"].as_str().unwrap();

    let job = fx
        .ok("GET", &format!("/service/tech/jobs/{id}"), &tech.key, None)
        .await;
    assert!(
        job["quote"].is_null() && job["invoice"].is_null(),
        "technicians never see prices"
    );
    assert!(job["customer_id"].is_null());
    assert_eq!(
        fx.call(
            "GET",
            &format!("/service/tech/jobs/{id}"),
            Some(&rival.key),
            None
        )
        .await
        .status(),
        404
    );
    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/tech/jobs/{id}/start"),
            Some(&rival.key),
            None
        )
        .await
        .status(),
        404
    );
    assert_eq!(
        fx.call("GET", "/service/tech/jobs", Some(&fx.alice), None)
            .await
            .status(),
        403,
        "customers are not technicians"
    );
    assert_eq!(
        fx.call("GET", "/service/tech/jobs", Some(&fx.admin), None)
            .await
            .status(),
        403
    );
    let mine = fx.ok("GET", "/service/tech/jobs", &tech.key, None).await;
    assert_eq!(mine["items"].as_array().unwrap().len(), 1);
    let none = fx.ok("GET", "/service/tech/jobs", &rival.key, None).await;
    assert!(none["items"].as_array().unwrap().is_empty());
    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/orders/{id}/cancel"),
            Some(&tech.key),
            Some(json!({}))
        )
        .await
        .status(),
        404,
        "a technician is not the customer"
    );

    fx.execute(
        "UPDATE sefir_fs_technicians SET active = FALSE WHERE id = $1::uuid",
        vec![tech.id.clone().into()],
    )
    .await;
    assert_eq!(
        fx.call("GET", "/service/tech/jobs", Some(&tech.key), None)
            .await
            .status(),
        403,
        "deactivated technicians lose access"
    );
}

#[tokio::test]
async fn the_visit_lifecycle_updates_presence_everywhere() {
    let fx = fx!();
    let service = fx.create_service(0).await;
    let tech = fx.technician(&service, None).await;
    let order = fx.scheduled(&fx.alice, &service, &tech, None).await;
    let id = order["id"].as_str().unwrap();
    let presence =
        |list: &Value| -> String { list["items"][0]["presence"].as_str().unwrap().to_owned() };

    assert_eq!(
        fx.ok("GET", "/service/orders", &fx.alice.clone(), None)
            .await["items"][0]["presence"],
        "scheduled"
    );
    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/tech/jobs/{id}/complete"),
            Some(&tech.key),
            Some(json!({"summary":"x"}))
        )
        .await
        .status(),
        409,
        "cannot finish before starting"
    );
    let travelling = fx
        .ok(
            "POST",
            &format!("/service/tech/jobs/{id}/travel"),
            &tech.key,
            None,
        )
        .await;
    assert_eq!(travelling["presence"], "en_route");
    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/tech/jobs/{id}/travel"),
            Some(&tech.key),
            None
        )
        .await
        .status(),
        409
    );
    assert_eq!(
        presence(
            &fx.ok("GET", "/service/orders", &fx.alice.clone(), None)
                .await
        ),
        "en_route"
    );
    let admin_list = fx
        .ok(
            "GET",
            &format!("/service/admin/orders?technician_id={}", tech.id),
            &fx.admin.clone(),
            None,
        )
        .await;
    assert_eq!(
        presence(&admin_list),
        "en_route",
        "administrators see presence in lists too"
    );

    let working = fx
        .ok(
            "POST",
            &format!("/service/tech/jobs/{id}/start"),
            &tech.key,
            None,
        )
        .await;
    assert_eq!(
        (
            working["status"].as_str().unwrap(),
            working["presence"].as_str().unwrap()
        ),
        ("in_progress", "on_site")
    );
    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/orders/{id}/cancel"),
            Some(&fx.alice),
            Some(json!({}))
        )
        .await
        .status(),
        409,
        "no cancelling once work started"
    );
    let done = fx
        .ok(
            "POST",
            &format!("/service/tech/jobs/{id}/complete"),
            &tech.key,
            Some(json!({"summary":"Replaced the valve"})),
        )
        .await;
    assert_eq!(
        (
            done["status"].as_str().unwrap(),
            done["presence"].as_str().unwrap()
        ),
        ("completed", "finished")
    );
    assert_eq!(done["completion_summary"], "Replaced the valve");
    assert_eq!(
        presence(
            &fx.ok("GET", "/service/orders", &fx.alice.clone(), None)
                .await
        ),
        "finished"
    );
}

// ------------------------------------------------------------ location privacy

#[tokio::test]
async fn location_is_hidden_by_default_even_while_the_technician_travels() {
    let fx = fx!();
    let service = fx.create_service(0).await;
    let tech = fx.technician(&service, None).await;
    let order = fx
        .scheduled(&fx.alice, &service, &tech, Some((41.0, 29.0)))
        .await;
    let id = order["id"].as_str().unwrap();
    fx.ok(
        "POST",
        &format!("/service/tech/jobs/{id}/travel"),
        &tech.key,
        None,
    )
    .await;

    let report = fx
        .ok(
            "POST",
            "/service/tech/position",
            &tech.key,
            Some(json!({"lat": 41.001, "lng": 29.001})),
        )
        .await;
    assert_eq!(
        report["stored"], false,
        "nothing is kept without permission"
    );
    let view = fx.location(id, &fx.alice).await;
    assert_eq!(view["shared"], false);
    assert!(view["point"].is_null() && view["eta_minutes"].is_null());
    let privacy = fx.ok("GET", "/service/tech/privacy", &tech.key, None).await;
    assert_eq!(privacy["mode"], "per_order");
    assert!(privacy["shared_work_orders"].as_array().unwrap().is_empty());
    assert_eq!(
        fx.ok("GET", "/service/orders", &fx.alice.clone(), None)
            .await["items"][0]["presence"],
        "en_route",
        "presence stays visible"
    );
}

#[tokio::test]
async fn an_allowed_job_shows_the_position_only_while_travelling() {
    let fx = fx!();
    let service = fx.create_service(0).await;
    let tech = fx.technician(&service, None).await;
    let order = fx
        .scheduled(&fx.alice, &service, &tech, Some((41.0, 29.0)))
        .await;
    let id = order["id"].as_str().unwrap();

    let granted = fx
        .ok(
            "PUT",
            &format!("/service/tech/jobs/{id}/sharing"),
            &tech.key.clone(),
            Some(json!({"share": true})),
        )
        .await;
    assert_eq!(granted["shared_work_orders"][0], id);
    assert_eq!(
        fx.location(id, &fx.alice).await["shared"],
        false,
        "allowed, but not travelling yet"
    );
    assert_eq!(
        fx.ok(
            "POST",
            "/service/tech/position",
            &tech.key.clone(),
            Some(json!({"lat": 41.01, "lng": 29.01}))
        )
        .await["stored"],
        false,
        "not travelling, so nothing is kept"
    );

    fx.ok(
        "POST",
        &format!("/service/tech/jobs/{id}/travel"),
        &tech.key.clone(),
        None,
    )
    .await;
    assert_eq!(
        fx.ok(
            "POST",
            "/service/tech/position",
            &tech.key.clone(),
            Some(json!({"lat": 41.01, "lng": 29.01, "accuracy_m": 12}))
        )
        .await["stored"],
        true
    );
    let view = fx.location(id, &fx.alice).await;
    assert_eq!(view["shared"], true);
    assert_eq!(view["point"]["lat"], 41.01);
    assert_eq!(view["accuracy_m"], 12);
    assert!(view["distance_m"].as_u64().unwrap() > 1_000);
    assert!(view["eta_minutes"].as_u64().unwrap() >= 1);

    assert_eq!(
        fx.call(
            "GET",
            &format!("/service/orders/{id}/location"),
            Some(&fx.bob),
            None
        )
        .await
        .status(),
        404,
        "other customers learn nothing"
    );
    assert_eq!(
        fx.call("GET", &format!("/service/orders/{id}/location"), None, None)
            .await
            .status(),
        401
    );
    assert_eq!(
        fx.call(
            "GET",
            &format!("/service/admin/orders/{id}/location"),
            Some(&fx.admin),
            None
        )
        .await
        .status(),
        404,
        "administrators get no live position"
    );

    let started = fx
        .ok(
            "POST",
            &format!("/service/tech/jobs/{id}/start"),
            &tech.key.clone(),
            None,
        )
        .await;
    assert_eq!(started["presence"], "on_site");
    assert_eq!(
        fx.location(id, &fx.alice).await["shared"],
        false,
        "sharing ends when work starts"
    );
    assert!(
        fx.ok("GET", "/service/tech/privacy", &tech.key.clone(), None)
            .await["shared_work_orders"]
            .as_array()
            .unwrap()
            .is_empty(),
        "the permission is gone, not just hidden"
    );
}

#[tokio::test]
async fn a_technician_can_withdraw_permission_for_one_job_at_any_time() {
    let fx = fx!();
    let service = fx.create_service(0).await;
    let tech = fx.technician(&service, None).await;
    let first = fx
        .scheduled(&fx.alice, &service, &tech, Some((41.0, 29.0)))
        .await;
    let (start, end) = window(300, 60);
    let second_order = fx
        .approved(&fx.bob, &service, 100, Some((41.0, 29.0)))
        .await;
    let second = fx
        .schedule(second_order["id"].as_str().unwrap(), &tech.id, &start, &end)
        .await;
    let (a, b) = (
        first["id"].as_str().unwrap(),
        second["id"].as_str().unwrap(),
    );
    for id in [a, b] {
        fx.ok(
            "PUT",
            &format!("/service/tech/jobs/{id}/sharing"),
            &tech.key.clone(),
            Some(json!({"share": true})),
        )
        .await;
    }
    fx.ok(
        "POST",
        &format!("/service/tech/jobs/{a}/travel"),
        &tech.key.clone(),
        None,
    )
    .await;
    fx.ok(
        "POST",
        "/service/tech/position",
        &tech.key.clone(),
        Some(json!({"lat": 41.0, "lng": 29.0})),
    )
    .await;
    assert_eq!(fx.location(a, &fx.alice).await["shared"], true);

    let withdrawn = fx
        .ok(
            "PUT",
            &format!("/service/tech/jobs/{a}/sharing"),
            &tech.key.clone(),
            Some(json!({"share": false})),
        )
        .await;
    assert_eq!(
        withdrawn["shared_work_orders"].as_array().unwrap().len(),
        1,
        "only the other job stays allowed"
    );
    assert_eq!(
        fx.location(a, &fx.alice).await["shared"],
        false,
        "withdrawal takes effect immediately"
    );
    assert_eq!(
        fx.call(
            "PUT",
            &format!("/service/tech/jobs/{a}/sharing"),
            Some(&fx.alice),
            Some(json!({"share": true}))
        )
        .await
        .status(),
        403,
        "customers cannot grant on the technician's behalf"
    );
    let rival = fx.technician(&service, None).await;
    assert_eq!(
        fx.call(
            "PUT",
            &format!("/service/tech/jobs/{a}/sharing"),
            Some(&rival.key),
            Some(json!({"share": true}))
        )
        .await
        .status(),
        404
    );
}

#[tokio::test]
async fn blocking_withdraws_everything_and_cannot_be_bypassed() {
    let fx = fx!();
    let service = fx.create_service(0).await;
    let tech = fx.technician(&service, None).await;
    let order = fx
        .scheduled(&fx.alice, &service, &tech, Some((41.0, 29.0)))
        .await;
    let id = order["id"].as_str().unwrap();
    fx.ok(
        "PUT",
        &format!("/service/tech/jobs/{id}/sharing"),
        &tech.key.clone(),
        Some(json!({"share": true})),
    )
    .await;
    fx.ok(
        "POST",
        &format!("/service/tech/jobs/{id}/travel"),
        &tech.key.clone(),
        None,
    )
    .await;
    fx.ok(
        "POST",
        "/service/tech/position",
        &tech.key.clone(),
        Some(json!({"lat": 41.0, "lng": 29.0})),
    )
    .await;
    assert_eq!(fx.location(id, &fx.alice).await["shared"], true);

    let blocked = fx
        .ok(
            "PUT",
            "/service/tech/privacy",
            &tech.key.clone(),
            Some(json!({"mode": "blocked"})),
        )
        .await;
    assert_eq!(blocked["mode"], "blocked");
    assert!(
        blocked["shared_work_orders"].as_array().unwrap().is_empty(),
        "every permission is deleted"
    );
    assert_eq!(fx.location(id, &fx.alice).await["shared"], false);
    let stored = fx
        .db
        .connection()
        .query_one(Statement::from_sql_and_values(
            DatabaseBackend::Postgres,
            "SELECT COUNT(*)::bigint AS n FROM sefir_fs_positions WHERE technician_id = $1::uuid",
            vec![tech.id.clone().into()],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.try_get::<i64>("", "n").unwrap(),
        0,
        "the stored position is deleted, not just hidden"
    );

    let regrant = fx
        .call(
            "PUT",
            &format!("/service/tech/jobs/{id}/sharing"),
            Some(&tech.key),
            Some(json!({"share": true})),
        )
        .await;
    assert_eq!(regrant.status(), 409);
    assert_eq!(regrant.json::<Value>()["code"], "location_sharing_blocked");
    assert_eq!(
        fx.ok(
            "POST",
            "/service/tech/position",
            &tech.key.clone(),
            Some(json!({"lat": 41.0, "lng": 29.0}))
        )
        .await["stored"],
        false
    );
    assert_eq!(fx.location(id, &fx.alice).await["shared"], false);
    assert_eq!(
        fx.ok("GET", "/service/orders", &fx.alice.clone(), None)
            .await["items"][0]["presence"],
        "en_route",
        "blocking never hides that the technician is on the way"
    );

    fx.ok(
        "PUT",
        "/service/tech/privacy",
        &tech.key.clone(),
        Some(json!({"mode": "per_order"})),
    )
    .await;
    assert_eq!(
        fx.location(id, &fx.alice).await["shared"],
        false,
        "unblocking does not bring old permissions back"
    );
    fx.ok(
        "PUT",
        &format!("/service/tech/jobs/{id}/sharing"),
        &tech.key.clone(),
        Some(json!({"share": true})),
    )
    .await;
    fx.ok(
        "POST",
        "/service/tech/position",
        &tech.key.clone(),
        Some(json!({"lat": 41.0, "lng": 29.0})),
    )
    .await;
    assert_eq!(
        fx.location(id, &fx.alice).await["shared"],
        true,
        "sharing works again after a deliberate new permission"
    );
}

#[tokio::test]
async fn stale_positions_and_ended_jobs_disappear() {
    let fx = fx!();
    let service = fx.create_service(0).await;
    let tech = fx.technician(&service, None).await;
    let order = fx
        .scheduled(&fx.alice, &service, &tech, Some((41.0, 29.0)))
        .await;
    let id = order["id"].as_str().unwrap();
    fx.ok(
        "PUT",
        &format!("/service/tech/jobs/{id}/sharing"),
        &tech.key.clone(),
        Some(json!({"share": true})),
    )
    .await;
    fx.ok(
        "POST",
        &format!("/service/tech/jobs/{id}/travel"),
        &tech.key.clone(),
        None,
    )
    .await;
    fx.ok(
        "POST",
        "/service/tech/position",
        &tech.key.clone(),
        Some(json!({"lat": 41.0, "lng": 29.0})),
    )
    .await;
    assert_eq!(fx.location(id, &fx.alice).await["shared"], true);

    fx.execute("UPDATE sefir_fs_positions SET updated_at = NOW() - INTERVAL '2 hours' WHERE technician_id = $1::uuid", vec![tech.id.clone().into()]).await;
    assert_eq!(
        fx.location(id, &fx.alice).await["shared"],
        false,
        "an old position is never shown"
    );
    let (positions, _) = fx.service.purge_stale().await.unwrap();
    assert!(positions >= 1, "stale positions are deleted by the sweeper");

    fx.ok(
        "POST",
        "/service/tech/position",
        &tech.key.clone(),
        Some(json!({"lat": 41.0, "lng": 29.0})),
    )
    .await;
    assert_eq!(fx.location(id, &fx.alice).await["shared"], true);
    fx.ok(
        "POST",
        &format!("/service/admin/orders/{id}/unschedule"),
        &fx.admin.clone(),
        None,
    )
    .await;
    assert_eq!(
        fx.location(id, &fx.alice).await["shared"],
        false,
        "unscheduling ends sharing"
    );
    assert!(
        fx.ok("GET", "/service/tech/privacy", &tech.key.clone(), None)
            .await["shared_work_orders"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        fx.ok(
            "POST",
            "/service/tech/position",
            &tech.key.clone(),
            Some(json!({"lat": 41.0, "lng": 29.0}))
        )
        .await["stored"],
        false
    );
}

#[tokio::test]
async fn invalid_positions_and_privacy_modes_are_rejected() {
    let fx = fx!();
    let service = fx.create_service(0).await;
    let tech = fx.technician(&service, None).await;
    for bad in [
        json!({"lat": 91, "lng": 0}),
        json!({"lat": 0, "lng": 181}),
        json!({"lat": 0}),
        json!({"lat": 0, "lng": 0, "alt": 1}),
    ] {
        let status = fx
            .call(
                "POST",
                "/service/tech/position",
                Some(&tech.key),
                Some(bad.clone()),
            )
            .await
            .status();
        assert!(matches!(status, 400 | 422), "{bad}: {status}");
    }
    for bad in [
        json!({"mode": "everyone"}),
        json!({"mode": "always"}),
        json!({}),
    ] {
        let status = fx
            .call(
                "PUT",
                "/service/tech/privacy",
                Some(&tech.key),
                Some(bad.clone()),
            )
            .await
            .status();
        assert!(matches!(status, 400 | 422), "{bad}: {status}");
    }
    let unscheduled = fx.approved(&fx.alice, &service, 100, None).await;
    let id = unscheduled["id"].as_str().unwrap();
    assert_eq!(
        fx.call(
            "PUT",
            &format!("/service/tech/jobs/{id}/sharing"),
            Some(&tech.key),
            Some(json!({"share": true}))
        )
        .await
        .status(),
        404,
        "not the technician's job"
    );
}

// ------------------------------------------------------------------ billing

#[tokio::test]
async fn invoices_follow_the_accepted_quote_and_get_paid_once() {
    let fx = fx!();
    let service = fx.create_service(0).await;
    let tech = fx.technician(&service, None).await;
    let admin = fx.admin.clone();
    let early = fx.approved(&fx.alice, &service, 10_000, None).await;
    let early_id = early["id"].as_str().unwrap();
    let too_early = fx
        .call(
            "POST",
            &format!("/service/admin/orders/{early_id}/invoice"),
            Some(&admin),
            Some(json!({"lines":[line(10_000)]})),
        )
        .await;
    assert_eq!(too_early.status(), 409);
    assert_eq!(too_early.json::<Value>()["code"], "order_not_completed");

    let order = fx.completed(&fx.alice, &service, &tech, 10_000).await;
    let id = order["id"].as_str().unwrap();
    let over = fx
        .call(
            "POST",
            &format!("/service/admin/orders/{id}/invoice"),
            Some(&admin),
            Some(json!({"lines":[line(11_001)]})),
        )
        .await;
    assert_eq!(over.status(), 409);
    assert_eq!(over.json::<Value>()["code"], "invoice_exceeds_quote");
    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/admin/orders/{id}/invoice"),
            Some(&fx.alice),
            Some(json!({"lines":[line(1)]}))
        )
        .await
        .status(),
        403
    );

    let invoice = fx
        .ok(
            "POST",
            &format!("/service/admin/orders/{id}/invoice"),
            &admin,
            Some(json!({"lines":[line(11_000)]})),
        )
        .await;
    assert_eq!(
        invoice["totals"]["gross"]["amount_minor"], 11_000,
        "10% over the quote is allowed"
    );
    assert!(invoice["number"].as_str().unwrap().starts_with("INV-"));
    let inv_id = invoice["id"].as_str().unwrap();
    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/admin/orders/{id}/invoice"),
            Some(&admin),
            Some(json!({"lines":[line(1_000)]}))
        )
        .await
        .status(),
        409,
        "one live invoice per order"
    );
    assert_eq!(
        fx.call(
            "GET",
            &format!("/service/invoices/{inv_id}"),
            Some(&fx.bob),
            None
        )
        .await
        .status(),
        404
    );
    assert_eq!(
        fx.call(
            "GET",
            &format!("/service/invoices/{inv_id}"),
            Some(&tech.key),
            None
        )
        .await
        .status(),
        404,
        "technicians never see invoices"
    );
    assert_eq!(
        fx.ok(
            "GET",
            &format!("/service/orders/{id}"),
            &fx.alice.clone(),
            None
        )
        .await["invoice"]["number"],
        invoice["number"]
    );

    let intent = fx
        .ok(
            "POST",
            &format!("/service/invoices/{inv_id}/pay"),
            &fx.alice.clone(),
            None,
        )
        .await;
    assert_eq!(intent["amount"]["amount_minor"], 11_000);
    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/invoices/{inv_id}/pay"),
            Some(&fx.bob),
            None
        )
        .await
        .status(),
        404
    );
    let event = paid_event(&intent, 11_000);
    assert_eq!(fx.webhook(&event).await.json::<Value>()["status"], "paid");
    assert_eq!(
        fx.webhook(&event).await.json::<Value>()["status"],
        "duplicate"
    );
    assert_eq!(
        fx.webhook(&paid_event(&intent, 11_000))
            .await
            .json::<Value>()["status"],
        "ignored",
        "a second success changes nothing"
    );
    let paid = fx
        .ok(
            "GET",
            &format!("/service/invoices/{inv_id}"),
            &fx.alice.clone(),
            None,
        )
        .await;
    assert_eq!(paid["status"], "paid");
    assert_eq!(paid["payment"]["status"], "succeeded");
    let again = fx
        .call(
            "POST",
            &format!("/service/invoices/{inv_id}/pay"),
            Some(&fx.alice),
            None,
        )
        .await;
    assert_eq!(again.json::<Value>()["code"], "invoice_not_payable");
    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/admin/invoices/{inv_id}/void"),
            Some(&admin),
            None
        )
        .await
        .status(),
        409,
        "paid invoices cannot be voided"
    );
}

#[tokio::test]
async fn voiding_lets_the_company_correct_an_invoice() {
    let fx = fx!();
    let service = fx.create_service(0).await;
    let tech = fx.technician(&service, None).await;
    let admin = fx.admin.clone();
    let order = fx.completed(&fx.alice, &service, &tech, 10_000).await;
    let id = order["id"].as_str().unwrap();
    let first = fx
        .ok(
            "POST",
            &format!("/service/admin/orders/{id}/invoice"),
            &admin,
            Some(json!({"lines":[line(9_000)]})),
        )
        .await;
    let first_id = first["id"].as_str().unwrap();
    let stale_intent = fx
        .ok(
            "POST",
            &format!("/service/invoices/{first_id}/pay"),
            &fx.alice.clone(),
            None,
        )
        .await;
    fx.ok(
        "POST",
        &format!("/service/admin/invoices/{first_id}/void"),
        &admin,
        None,
    )
    .await;
    let corrected = fx
        .ok(
            "POST",
            &format!("/service/admin/orders/{id}/invoice"),
            &admin,
            Some(json!({"lines":[line(9_500)]})),
        )
        .await;
    assert_ne!(corrected["id"], first["id"]);
    assert_eq!(
        fx.ok(
            "GET",
            &format!("/service/orders/{id}"),
            &fx.alice.clone(),
            None
        )
        .await["invoice"]["gross"]["amount_minor"],
        9_500,
        "the order shows the live invoice"
    );

    // The customer paid the old invoice anyway: money moved, so it must be refunded, never ignored.
    let late = fx.webhook(&paid_event(&stale_intent, 9_000)).await;
    assert_eq!(late.json::<Value>()["status"], "refund_required");
    let voided = fx
        .ok(
            "GET",
            &format!("/service/admin/invoices/{first_id}"),
            &admin,
            None,
        )
        .await;
    assert_eq!(
        voided["status"], "void",
        "a late payment never revives a voided invoice"
    );
    assert_eq!(voided["needs_refund"], true);
    let live = fx
        .ok(
            "GET",
            &format!(
                "/service/admin/invoices/{}",
                corrected["id"].as_str().unwrap()
            ),
            &admin,
            None,
        )
        .await;
    assert_eq!(
        (live["status"].as_str().unwrap(), &live["needs_refund"]),
        ("issued", &json!(false)),
        "the corrected invoice is untouched"
    );
}

#[tokio::test]
async fn wrong_amounts_and_unsigned_webhooks_never_mark_an_invoice_paid() {
    let fx = fx!();
    let service = fx.create_service(0).await;
    let tech = fx.technician(&service, None).await;
    let order = fx.completed(&fx.alice, &service, &tech, 5_000).await;
    let id = order["id"].as_str().unwrap();
    let invoice = fx
        .ok(
            "POST",
            &format!("/service/admin/orders/{id}/invoice"),
            &fx.admin.clone(),
            Some(json!({"lines":[line(5_000)]})),
        )
        .await;
    let inv_id = invoice["id"].as_str().unwrap();
    let intent = fx
        .ok(
            "POST",
            &format!("/service/invoices/{inv_id}/pay"),
            &fx.alice.clone(),
            None,
        )
        .await;

    let unsigned = fx
        .client
        .post("/service/webhooks/payments")
        .header("host", HOST)
        .json(&paid_event(&intent, 5_000))
        .send()
        .await;
    assert_eq!(unsigned.status(), 401);
    let short = fx.webhook(&paid_event(&intent, 1)).await;
    assert_eq!(short.json::<Value>()["status"], "refund_required");
    let flagged = fx
        .ok(
            "GET",
            &format!("/service/admin/invoices/{inv_id}"),
            &fx.admin.clone(),
            None,
        )
        .await;
    assert_eq!(flagged["status"], "issued", "the invoice stays open");
    assert_eq!(flagged["needs_refund"], true);
    let unknown = fx.webhook(&json!({"id": "e", "type": "payment.succeeded", "provider_ref": "nope", "amount_minor": 1, "currency": "TRY"})).await;
    assert_eq!(unknown.status(), 404);
}

#[tokio::test]
async fn warranty_visits_are_never_billed() {
    let fx = fx!();
    let service = fx.create_service(30).await;
    let tech = fx.technician(&service, None).await;
    let admin = fx.admin.clone();
    let original = fx.completed(&fx.alice, &service, &tech, 10_000).await;
    let oid = original["id"].as_str().unwrap();
    assert!(original["warranty_until"].is_string());
    let claim = fx
        .ok(
            "POST",
            &format!("/service/orders/{oid}/claims"),
            &fx.alice.clone(),
            Some(json!({"description":"Leaks again"})),
        )
        .await;
    let accepted = fx
        .ok(
            "POST",
            &format!(
                "/service/admin/claims/{}/accept",
                claim["id"].as_str().unwrap()
            ),
            &admin,
            Some(json!({"note":"Sorry about that"})),
        )
        .await;
    let followup_id = accepted["followup_work_order_id"].as_str().unwrap();
    let blocked = fx
        .call(
            "POST",
            &format!("/service/admin/orders/{followup_id}/invoice"),
            Some(&admin),
            Some(json!({"lines":[line(1)]})),
        )
        .await;
    assert_eq!(blocked.status(), 409);
}

// ------------------------------------------------------- reviews and warranty

#[tokio::test]
async fn reviews_update_the_technician_rating_once_per_visit() {
    let fx = fx!();
    let service = fx.create_service(0).await;
    let tech = fx.technician(&service, None).await;
    let other_tech = fx.technician(&service, None).await;
    let pending = fx.scheduled(&fx.alice, &service, &other_tech, None).await;
    let pid = pending["id"].as_str().unwrap();
    let early = fx
        .call(
            "POST",
            &format!("/service/orders/{pid}/review"),
            Some(&fx.alice),
            Some(json!({"rating": 5})),
        )
        .await;
    assert_eq!(early.status(), 409, "only finished visits can be reviewed");

    let first = fx.completed(&fx.alice, &service, &tech, 100).await;
    let second = fx.completed(&fx.bob, &service, &tech, 100).await;
    let (a, b) = (
        first["id"].as_str().unwrap(),
        second["id"].as_str().unwrap(),
    );
    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/orders/{a}/review"),
            Some(&fx.bob),
            Some(json!({"rating": 1}))
        )
        .await
        .status(),
        404,
        "only the customer can review"
    );
    for bad in [
        json!({"rating": 0}),
        json!({"rating": 6}),
        json!({"rating": 5, "extra": 1}),
    ] {
        let status = fx
            .call(
                "POST",
                &format!("/service/orders/{a}/review"),
                Some(&fx.alice),
                Some(bad.clone()),
            )
            .await
            .status();
        assert!(matches!(status, 400 | 422), "{bad}: {status}");
    }
    let reviewed = fx
        .ok(
            "POST",
            &format!("/service/orders/{a}/review"),
            &fx.alice.clone(),
            Some(json!({"rating": 5, "comment": "Fast and tidy"})),
        )
        .await;
    assert_eq!(reviewed["review"]["rating"], 5);
    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/orders/{a}/review"),
            Some(&fx.alice),
            Some(json!({"rating": 1}))
        )
        .await
        .json::<Value>()["code"],
        "already_reviewed"
    );
    fx.ok(
        "POST",
        &format!("/service/orders/{b}/review"),
        &fx.bob.clone(),
        Some(json!({"rating": 4})),
    )
    .await;
    let profile = fx
        .ok(
            "GET",
            &format!("/service/admin/technicians/{}", tech.id),
            &fx.admin.clone(),
            None,
        )
        .await;
    assert_eq!(profile["rating_count"], 2);
    assert_eq!(profile["rating_avg"], 4.5);
}

#[tokio::test]
async fn warranty_claims_work_only_inside_the_warranty() {
    let fx = fx!();
    let covered = fx.create_service(30).await;
    let uncovered = fx.create_service(0).await;
    let tech = fx.technician(&covered, None).await;
    let tech_b = fx.technician(&uncovered, None).await;
    let admin = fx.admin.clone();
    let order = fx.completed(&fx.alice, &covered, &tech, 100).await;
    let id = order["id"].as_str().unwrap();
    let none = fx.completed(&fx.alice, &uncovered, &tech_b, 100).await;
    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/orders/{}/claims", none["id"].as_str().unwrap()),
            Some(&fx.alice),
            Some(json!({"description":"x"}))
        )
        .await
        .json::<Value>()["code"],
        "warranty_expired"
    );
    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/orders/{id}/claims"),
            Some(&fx.bob),
            Some(json!({"description":"x"}))
        )
        .await
        .status(),
        404
    );
    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/orders/{id}/claims"),
            Some(&fx.alice),
            Some(json!({"description":" "}))
        )
        .await
        .status(),
        422
    );

    let claim = fx
        .ok(
            "POST",
            &format!("/service/orders/{id}/claims"),
            &fx.alice.clone(),
            Some(json!({"description":"Leaks again"})),
        )
        .await;
    let claim_id = claim["id"].as_str().unwrap();
    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/orders/{id}/claims"),
            Some(&fx.alice),
            Some(json!({"description":"again"}))
        )
        .await
        .json::<Value>()["code"],
        "claim_open"
    );
    assert_eq!(
        fx.call(
            "GET",
            &format!("/service/claims/{claim_id}"),
            Some(&fx.bob),
            None
        )
        .await
        .status(),
        404
    );
    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/admin/claims/{claim_id}/accept"),
            Some(&fx.alice),
            Some(json!({}))
        )
        .await
        .status(),
        403
    );

    let accepted = fx
        .ok(
            "POST",
            &format!("/service/admin/claims/{claim_id}/accept"),
            &admin,
            Some(json!({})),
        )
        .await;
    assert_eq!(accepted["status"], "accepted");
    let followup = fx
        .ok(
            "GET",
            &format!(
                "/service/orders/{}",
                accepted["followup_work_order_id"].as_str().unwrap()
            ),
            &fx.alice.clone(),
            None,
        )
        .await;
    assert_eq!(
        followup["status"], "approved",
        "the follow-up can be scheduled straight away"
    );
    assert_eq!(followup["warranty_of"], id);
    assert_eq!(followup["priority"], "urgent");
    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/admin/claims/{claim_id}/reject"),
            Some(&admin),
            Some(json!({}))
        )
        .await
        .json::<Value>()["code"],
        "claim_decided"
    );
    assert_eq!(
        fx.call(
            "POST",
            &format!(
                "/service/orders/{}/claims",
                followup["id"].as_str().unwrap()
            ),
            Some(&fx.alice),
            Some(json!({"description":"x"}))
        )
        .await
        .status(),
        409,
        "warranty visits carry no warranty of their own"
    );

    fx.execute("UPDATE sefir_fs_work_orders SET warranty_until = NOW() - INTERVAL '1 day' WHERE id = $1::uuid", vec![id.into()]).await;
    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/orders/{id}/claims"),
            Some(&fx.alice),
            Some(json!({"description":"late"}))
        )
        .await
        .json::<Value>()["code"],
        "warranty_expired"
    );
    let mine: Value = fx
        .ok("GET", "/service/claims", &fx.alice.clone(), None)
        .await;
    assert_eq!(mine["items"].as_array().unwrap().len(), 1);
}

// ---------------------------------------------------------- notes & listings

#[tokio::test]
async fn notes_respect_who_may_read_them() {
    let fx = fx!();
    let service = fx.create_service(0).await;
    let tech = fx.technician(&service, None).await;
    let order = fx.scheduled(&fx.alice, &service, &tech, None).await;
    let id = order["id"].as_str().unwrap();
    fx.ok(
        "POST",
        &format!("/service/tech/jobs/{id}/notes"),
        &tech.key.clone(),
        Some(json!({"body":"Gate code is 4321"})),
    )
    .await;
    fx.ok(
        "POST",
        &format!("/service/tech/jobs/{id}/notes"),
        &tech.key.clone(),
        Some(json!({"body":"On my way","customer_visible":true})),
    )
    .await;
    fx.ok(
        "POST",
        &format!("/service/admin/orders/{id}/notes"),
        &fx.admin.clone(),
        Some(json!({"body":"Customer is a VIP"})),
    )
    .await;
    let customer_note = fx
        .ok(
            "POST",
            &format!("/service/orders/{id}/notes"),
            &fx.alice.clone(),
            Some(json!({"body":"Please call first","customer_visible":false})),
        )
        .await;
    let bodies = |order: &Value| -> Vec<String> {
        order["notes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["body"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(
        bodies(&customer_note),
        ["On my way", "Please call first"],
        "internal notes are hidden, and a customer cannot hide their own"
    );
    assert_eq!(
        bodies(
            &fx.ok(
                "GET",
                &format!("/service/tech/jobs/{id}"),
                &tech.key.clone(),
                None
            )
            .await
        )
        .len(),
        4
    );
    assert_eq!(
        bodies(
            &fx.ok(
                "GET",
                &format!("/service/admin/orders/{id}"),
                &fx.admin.clone(),
                None
            )
            .await
        )
        .len(),
        4
    );
    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/orders/{id}/notes"),
            Some(&fx.bob),
            Some(json!({"body":"hi"}))
        )
        .await
        .status(),
        404
    );
    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/orders/{id}/notes"),
            Some(&fx.alice),
            Some(json!({"body":"  "}))
        )
        .await
        .status(),
        422
    );
    fx.ok(
        "POST",
        &format!("/service/orders/{id}/cancel"),
        &fx.alice.clone(),
        Some(json!({"reason":"Fixed it myself"})),
    )
    .await;
    assert_eq!(
        fx.call(
            "POST",
            &format!("/service/orders/{id}/notes"),
            Some(&fx.alice),
            Some(json!({"body":"late"}))
        )
        .await
        .status(),
        409,
        "cancelled orders take no notes"
    );
}

#[tokio::test]
async fn listings_paginate_filter_and_validate() {
    let fx = fx!();
    let service = fx.create_service(0).await;
    let tech = fx.technician(&service, None).await;
    let mut ids = Vec::new();
    for _ in 0..5 {
        ids.push(
            fx.request(&fx.alice, &service, None).await["id"]
                .as_str()
                .unwrap()
                .to_owned(),
        );
    }
    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..50 {
        let mut path = "/service/orders?limit=2".to_owned();
        if let Some(cursor) = &cursor {
            path.push_str(&format!("&cursor={cursor}"));
        }
        let page = fx.ok("GET", &path, &fx.alice.clone(), None).await;
        assert!(page["items"].as_array().unwrap().len() <= 2);
        seen.extend(
            page["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i["id"].as_str().unwrap().to_owned()),
        );
        match page["next_cursor"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => break,
        }
    }
    let mut unique = seen.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(
        (unique.len(), seen.len()),
        (5, 5),
        "every order exactly once"
    );
    for id in &ids {
        assert!(seen.contains(id));
    }
    for bad in ["limit=0", "limit=101", "cursor=garbage", "status=bogus"] {
        let status = fx
            .call(
                "GET",
                &format!("/service/orders?{bad}"),
                Some(&fx.alice),
                None,
            )
            .await
            .status();
        assert!(matches!(status, 400 | 422), "{bad}: {status}");
    }
    let requested = fx
        .ok(
            "GET",
            "/service/orders?status=requested",
            &fx.alice.clone(),
            None,
        )
        .await;
    assert_eq!(requested["items"].as_array().unwrap().len(), 5);
    let none = fx
        .ok(
            "GET",
            "/service/orders?status=completed",
            &fx.alice.clone(),
            None,
        )
        .await;
    assert!(none["items"].as_array().unwrap().is_empty());

    let booked = fx.approved(&fx.bob, &service, 100, None).await;
    let (start, end) = window(60, 60);
    fx.schedule(booked["id"].as_str().unwrap(), &tech.id, &start, &end)
        .await;
    let day = &start[..10];
    let by_day = fx
        .ok(
            "GET",
            &format!("/service/admin/orders?day={day}&technician_id={}", tech.id),
            &fx.admin.clone(),
            None,
        )
        .await;
    assert_eq!(by_day["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        fx.call(
            "GET",
            "/service/admin/orders?day=2026-02-30",
            Some(&fx.admin),
            None
        )
        .await
        .status(),
        422
    );
    assert_eq!(
        fx.call(
            "GET",
            "/service/admin/orders?day=yesterday",
            Some(&fx.admin),
            None
        )
        .await
        .status(),
        422
    );
}

// ------------------------------------------------------------------ platform

#[tokio::test]
async fn schema_setup_is_safe_while_the_service_is_busy() {
    let fx = fx!();
    let service = fx.create_service(0).await;
    let service_id = service["id"].as_str().unwrap().to_owned();
    let work = join_all((0..6).map(|n| {
        let fx = &fx;
        let service_id = service_id.clone();
        async move {
            let key = fx
                .api_keys
                .issue(
                    format!("busy-{n}-{}", fx.tag),
                    vec!["customer".to_owned()],
                    vec![],
                )
                .await
                .unwrap()
                .key;
            fx.call(
                "POST",
                "/service/requests",
                Some(&key),
                Some(json!({"service_id": service_id, "title": "t", "address": "a"})),
            )
            .await
            .status()
        }
    }));
    let migrations = join_all((0..6).map(|_| fx.service.migrate()));
    let (statuses, results) = tokio::join!(work, migrations);
    assert!(statuses.iter().all(|s| *s == 201));
    for result in results {
        result.expect("repeated migrations must not deadlock with traffic");
    }
}

#[tokio::test]
async fn the_openapi_document_describes_every_route() {
    let fx = fx!();
    let app = install(App::new().auth(AuthService::new()), fx.service.clone())
        .openapi("Field service", "1.0.0");
    let client = TestClient::new(app);
    let doc: Value = client.get("/openapi.json").send().await.json();
    let paths = doc["paths"].as_object().unwrap();
    for path in [
        "/service/services",
        "/service/requests",
        "/service/orders",
        "/service/orders/{id}/quote/accept",
        "/service/orders/{id}/location",
        "/service/orders/{id}/review",
        "/service/orders/{id}/claims",
        "/service/invoices/{id}/pay",
        "/service/webhooks/payments",
        "/service/tech/jobs",
        "/service/tech/privacy",
        "/service/tech/jobs/{id}/sharing",
        "/service/tech/position",
        "/service/admin/orders/{id}/schedule",
        "/service/admin/orders/{id}/suggestions",
        "/service/admin/claims/{id}/accept",
    ] {
        assert!(paths.contains_key(path), "{path} is not documented");
    }
    let text = doc.to_string();
    assert!(text.contains("en_route") && text.contains("per_order") && text.contains("blocked"));
    assert!(
        !paths
            .keys()
            .any(|p| p.contains("admin") && p.contains("location")),
        "no admin live-position route exists"
    );
}
