# sefir-fieldservice

Field service building blocks for Sefir: work orders, quotes, scheduling,
technicians, privacy-aware location, invoices and payments, reviews, and
warranty claims. It is built for one company that sends technicians to
customers (repairs, installations, maintenance).

- **Work orders** with a state machine: `requested`, `quoted`, `approved`,
  `scheduled`, `in_progress`, `completed`, `cancelled`.
- **Quotes** with versions, expiry, and exact money and tax (it reuses
  `sefir-commerce`'s `Money` and pricing).
- **Dispatch** that cannot double-book a technician, with ranked suggestions
  from fixed home bases.
- **Role-aware views.** Customers see their own orders and prices.
  Technicians see their jobs without prices or customer accounts.
  Administrators see everything.
- **Location privacy.** A technician allows sharing per job, or blocks it for
  every job. Sharing only shows a position while the technician travels to an
  allowed job, ends on its own when work starts, and stale positions are
  deleted. Presence (`en_route`, `on_site`, ...) stays visible in every list.
- **Invoices and payments** through the `PaymentProvider` trait, with signed
  webhooks, event deduplication, and refund flagging.
- **Reviews and warranty claims** with follow-up visits that are never billed.

Requires PostgreSQL. See the
[guide chapter](https://github.com/sefir-rs/sefir/blob/main/docs/book/src/fieldservice.md)
and `examples/fieldservice`.

> The bundled mock payment provider never moves money. Implement
> `sefir_commerce::payment::PaymentProvider` for your processor before going live.

Sefir is pre-1.0 and has not been independently audited.

## License

Licensed under either of Apache License, Version 2.0 or MIT license at your option.
