//! The generated OpenAPI document must describe every shop route and type.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::Arc;

use sefir::prelude::*;
use sefir_commerce::money::Currency;
use sefir_commerce::payment::MockPaymentProvider;
use sefir_commerce::{CommerceConfig, CommerceService, install};
use serde_json::Value;

async fn document() -> Option<Value> {
    // The service is never used; the database is only needed to construct it.
    let url = std::env::var("DATABASE_URL")
        .ok()
        .filter(|url| !url.is_empty())?;
    let db = Database::connect(&url).await.unwrap();
    let provider = MockPaymentProvider::new(Secret::new("x".repeat(32))).unwrap();
    let shop =
        CommerceService::new(db, CommerceConfig::new(Currency::Try), Arc::new(provider)).unwrap();
    let app = install(App::new(), shop).openapi("Shop", "1.0.0");
    let client = sefir::test::TestClient::new(app);
    let response = client.get("/openapi.json").send().await;
    assert_eq!(response.status(), 200, "{}", response.text());
    Some(response.json())
}

#[tokio::test]
async fn every_route_is_documented_with_typed_schemas() {
    let Some(doc) = document().await else { return };
    let paths = doc["paths"].as_object().unwrap();
    for (path, methods) in [
        ("/shop/products", vec!["get"]),
        ("/shop/products/{id}", vec!["get"]),
        ("/shop/cart", vec!["get", "delete"]),
        ("/shop/cart/items/{product_id}", vec!["put", "delete"]),
        ("/shop/checkout", vec!["post"]),
        ("/shop/orders", vec!["get"]),
        ("/shop/orders/{id}", vec!["get"]),
        ("/shop/orders/{id}/cancel", vec!["post"]),
        ("/shop/orders/{id}/pay", vec!["post"]),
        ("/shop/webhooks/payments", vec!["post"]),
        ("/shop/admin/products", vec!["get", "post"]),
        ("/shop/admin/products/{id}", vec!["get", "patch"]),
        ("/shop/admin/products/{id}/stock", vec!["post"]),
        ("/shop/admin/orders", vec!["get"]),
        ("/shop/admin/orders/{id}", vec!["get"]),
        ("/shop/admin/orders/{id}/cancel", vec!["post"]),
        ("/shop/admin/orders/{id}/ship", vec!["post"]),
        ("/shop/admin/orders/{id}/deliver", vec!["post"]),
    ] {
        let item = paths.get(path).unwrap_or_else(|| panic!("{path} missing"));
        for method in methods {
            assert!(item.get(method).is_some(), "{method} {path} missing");
        }
    }
    let text = doc.to_string();
    assert!(
        text.contains("amount_minor"),
        "Money must be described in minor units"
    );
    assert!(
        text.contains("pending_payment"),
        "order statuses must be enumerated"
    );
    assert!(text.contains("\"TRY\""), "currencies must be enumerated");
    assert!(
        !text.contains("client_secret_value"),
        "no secrets in the document"
    );
}
