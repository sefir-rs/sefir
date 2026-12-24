# Field service

`sefir-fieldservice` is for a company that sends technicians to customers. It
covers requests, quotes, dispatch, the technician's visit, invoices, reviews,
and warranty, with a location model that protects technicians' privacy.

```toml
[dependencies]
sefir = { version = "0.1", features = ["auth", "data"] }
sefir-commerce = "0.1"
sefir-fieldservice = "0.1"
```

```rust,ignore
use std::sync::Arc;
use sefir::prelude::*;
use sefir_commerce::money::Currency;
use sefir_commerce::payment::MockPaymentProvider;
use sefir_fieldservice::{FieldService, FieldServiceConfig, install};

let db = Database::connect(&database_url).await?;
let provider = MockPaymentProvider::new(Secret::new(webhook_secret))?;
let config = FieldServiceConfig::new(Currency::Try).utc_offset_minutes(180);
let service = FieldService::new(db, config, Arc::new(provider))?;
service.migrate().await?;
service.spawn_sweeper(std::time::Duration::from_secs(60));

let app = install(
    App::new()
        .idempotency(Idempotency::in_memory(IdempotencyConfig::default()))
        .auth(auth),
    service,
);
```

`examples/fieldservice` is a complete runnable version with accounts, sessions,
and CSRF.

## Roles

Accounts carry roles. `admin` dispatches work and manages the catalog,
technicians and billing. `technician` accounts work their own jobs; the account
must also have a technician profile. Everyone else is a customer.

## Life of a work order

```text
requested ─► quoted ─► approved ─► scheduled ─► in_progress ─► completed
    ▲           │                      │
    └───────────┘ (quote rejected)     └─► approved (unscheduled)
 requested, quoted, approved and scheduled can all be cancelled
```

1. The customer sends `POST /service/requests` (use an `Idempotency-Key`).
2. An administrator quotes it. The customer accepts or rejects. Quotes expire.
3. An administrator books a technician. The booking is checked against the
   technician's calendar under a row lock, so two dispatchers cannot double-book.
   `GET /service/admin/orders/{id}/suggestions` ranks technicians.
4. The technician sets off, starts work, and completes it with a summary.
5. An administrator invoices completed work (within the quote plus a tolerance).
   The customer pays through the payment provider.
6. The customer can rate the visit, and open a warranty claim while covered.

## What each role sees

| | Customer | Technician | Administrator |
|---|---|---|---|
| Orders | their own | their assigned jobs | all |
| Prices, quotes, invoices | their own | never | all |
| Customer account id | never | never | yes |
| Internal notes | no | yes | yes |
| Live position | only when allowed | n/a | never |

Other customers' records read as `404`, never `403`.

## Location privacy

Technicians control whether customers see where they are:

- **Per job (default).** `PUT /service/tech/jobs/{id}/sharing` with
  `{"share": true}` allows it for one job; `{"share": false}` withdraws it.
- **Block everything.** `PUT /service/tech/privacy` with `{"mode": "blocked"}`
  deletes every permission and the stored position, and refuses new ones.

A position is shown only for an allowed job while the technician is travelling
to it and the position is fresh. Starting work, unscheduling, cancelling, and
finishing end sharing automatically. Unblocking never restores old permissions.

`GET /service/orders/{id}/location` returns `shared: false` for every reason,
so it never reveals whether sharing is blocked or just not allowed yet.

What stays visible regardless: **presence**. Every order in every list carries
`presence`, one of `unassigned`, `scheduled`, `en_route`, `on_site`,
`finished`. It comes from the order, not from the position, so "the technician
is on the way" is always known without exposing where they are.

## Payments

Implement `sefir_commerce::payment::PaymentProvider` for your processor. Events
are authenticated, deduplicated, and amount-checked. A payment that cannot be
applied (wrong amount, voided invoice) is recorded as `refund_required` and
the invoice is flagged `needs_refund`. `FieldService::production_issues`
reports the mock provider so a production preflight can refuse to start.

## Not included

Multi-company marketplaces, recurring contracts, parts inventory, turn-by-turn
routing, notifications, and refunds. See
[ADR-0032](https://github.com/sefir-rs/sefir/blob/main/docs/adr/0032-fieldservice-module.md).
