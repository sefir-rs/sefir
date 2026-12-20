# ADR-0031: E-commerce module (`sefir-commerce`)

- **Status:** Accepted
- **Date:** 2026-12-20
- **Deciders:** Sefir maintainers

## Context

Shops need the same hard parts every time: exact money arithmetic, stock that
never oversells, orders that survive price changes, and payment webhooks that
are authenticated and safe to receive twice. Getting any of them wrong costs
real money, so they belong in one reviewed module instead of every application.

## Decision

- **Money** is an integer in the currency's minor unit with an ISO 4217
  currency (`Money`, `Currency`). Floating point is never used. Amounts are
  capped (`MAX_PRICE_MINOR`, quantities 1 to 1000, 100 cart lines) so no valid
  cart can overflow `i64`; a test proves the worst case.
- **Tax** is a per-product rate in basis points. A shop is either
  tax-inclusive or tax-exclusive. Rounding is half away from zero, once per
  line, and order totals are the sum of the stored lines.
- **Orders snapshot** sku, name, unit price and tax rate at checkout. Later
  catalog edits never change a placed order.
- **Stock** is reserved at checkout and committed on payment. All changes run in
  PostgreSQL transactions that lock rows in a fixed order (owner advisory lock,
  order, payments, products sorted by id). `CHECK (stock_reserved <= stock_on_hand)`
  and non-negative checks make oversell impossible even if application code is
  wrong.
- **Reservations expire** after a configurable TTL. `expire_reservations`
  cancels lapsed orders and releases stock; `spawn_sweeper` runs it on a timer.
- **Order states** are `pending_payment`, `paid`, `shipped`, `delivered`,
  `cancelled` with four allowed transitions. Paid orders cannot be cancelled
  because that needs a refund flow, which is out of scope for this version.
- **Payments** go through the `PaymentProvider` trait. Provider calls happen
  outside database transactions and under a timeout. The crate ships a mock
  provider and an HMAC webhook scheme (`t=<unix>,v1=<hex>`, 5-minute window,
  constant-time compare). Real processors are adapters; none is bundled
  because they cannot be verified without sandbox credentials.
- **Webhooks** are authenticated before parsing, deduplicated by
  `(provider, event_id)`, and amount-checked. A payment that cannot be applied
  (wrong amount, order already cancelled) is recorded as `refund_required` and
  the order is flagged `needs_refund`; it is never silently dropped or applied.
- **Access control**: customers only see their own orders (other owners' orders
  read as `404`); administrators are users with the configured role. Shoppers
  never see exact stock levels.
- **Idempotency**: checkout is safe to retry when the application enables
  `App::idempotency` and clients send `Idempotency-Key`; keys are scoped per
  credential.
- **Schema** is created by `ensure_schema`, idempotent and lock-free when the
  schema is already complete, so it is safe while serving traffic.

## Out of scope

Coupons, shipping rates, refunds and returns, multi-currency carts, inventory
across warehouses, and background email. Each can be layered on without changing
the stored model above.

## Consequences

- Integration tests need PostgreSQL (`DATABASE_URL`) and skip without it; CI
  provides a service container.
- The module is `sefir-commerce`, a separate crate, so applications that do not
  sell anything do not compile it.
- The mock provider makes `CommerceService::production_issues` non-empty, and
  the example shop refuses to start in production with it.
