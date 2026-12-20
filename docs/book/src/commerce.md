# E-commerce

`sefir-commerce` provides the parts of an online shop that are easy to get
wrong: exact money, stock that cannot oversell, orders that keep their prices,
and payment webhooks that are authenticated and safe to receive twice.

```toml
[dependencies]
sefir = { version = "0.1", features = ["auth", "data"] }
sefir-commerce = "0.1"
```

## Wiring it up

```rust,ignore
use std::sync::Arc;
use sefir::prelude::*;
use sefir_commerce::money::Currency;
use sefir_commerce::payment::MockPaymentProvider;
use sefir_commerce::{CommerceConfig, CommerceService, install};

let db = Database::connect(&database_url).await?;
let provider = MockPaymentProvider::new(Secret::new(webhook_secret))?;
let shop = CommerceService::new(db, CommerceConfig::new(Currency::Try), Arc::new(provider))?;
shop.migrate().await?;
shop.spawn_sweeper(std::time::Duration::from_secs(60));

let app = install(
    App::new()
        .idempotency(Idempotency::in_memory(IdempotencyConfig::default()))
        .auth(auth),
    shop,
);
```

`examples/shop` is a complete runnable version with accounts, sessions and CSRF.

## Money and tax

`Money` is an integer in the currency's minor unit plus an ISO 4217 code, and
never a float. A shop sells in one currency and is either tax-inclusive or
tax-exclusive. Tax rates are basis points (`2000` is 20 %). Rounding is half
away from zero, once per line, so an order's totals always equal the sum of its
lines.

## Routes

| Route | Who |
|---|---|
| `GET /shop/products`, `GET /shop/products/{id}` | anyone |
| `GET/DELETE /shop/cart`, `PUT/DELETE /shop/cart/items/{product_id}` | signed-in customer |
| `POST /shop/checkout` | signed-in customer |
| `GET /shop/orders`, `GET /shop/orders/{id}`, `POST .../cancel`, `POST .../pay` | the order's owner |
| `POST /shop/webhooks/payments` | the payment provider (signed) |
| `/shop/admin/products...`, `/shop/admin/orders...` | users with the admin role |

Other customers' orders read as `404`. Shoppers see `in_stock`, never exact
stock levels.

## Orders and stock

```text
pending_payment ──► paid ──► shipped ──► delivered
       └──► cancelled
```

Checkout snapshots prices into the order and **reserves** stock. Payment
**commits** it. Unpaid orders lapse after `reservation_ttl` and release their
stock. Database `CHECK` constraints stop reserved stock from exceeding stock on
hand, so a bug can fail a request but never oversell. Paid orders cannot be
cancelled in this version because that needs refunds.

Send an `Idempotency-Key` header on `POST /shop/checkout` so a retried request
returns the original order.

## Payments

Implement `PaymentProvider` for your processor:

- `create_intent` creates the charge. It runs outside database transactions and
  under `provider_timeout`.
- `parse_webhook` must authenticate the request before parsing it. Use
  `verify_signature` if your provider has no scheme of its own.

Events are deduplicated by `(provider, event_id)` and the amount must match the
order. Anything that cannot be applied is recorded as `refund_required` and the
order is flagged `needs_refund`; reconcile those with your processor.
`MockPaymentProvider` never moves money, and `CommerceService::production_issues`
reports it so a production preflight can refuse to start.

## Not included

Coupons, shipping rates, refunds and returns, and multi-warehouse inventory.
See [ADR-0031](https://github.com/sefir-rs/sefir/blob/main/docs/adr/0031-commerce-module.md).
