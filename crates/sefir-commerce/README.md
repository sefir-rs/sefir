# sefir-commerce

E-commerce building blocks for Sefir: catalog, stock, carts, pricing and tax,
orders, and payments.

- Exact money (`Money`, ISO 4217 `Currency`) in minor units, never floats.
- Tax-inclusive or exclusive pricing in basis points with per-line rounding.
- Stock that cannot oversell: reservations at checkout, commit on payment,
  database `CHECK` constraints as a backstop, expiring reservations.
- Orders that snapshot prices, with a four-transition state machine.
- A `PaymentProvider` trait, signed and replay-resistant webhooks, event
  deduplication, and refund flagging for payments that cannot be applied.
- Ready-made routes (`install`) with OpenAPI, customer/admin separation, and
  keyset pagination.

Requires PostgreSQL. See the
[guide chapter](https://github.com/sefir-rs/sefir/blob/main/docs/book/src/commerce.md)
and `examples/shop`.

> The bundled `MockPaymentProvider` never moves money. Implement
> `PaymentProvider` for your processor before going live.

Sefir is pre-1.0 and has not been independently audited.

## License

Licensed under either of Apache License, Version 2.0 or MIT license at your option.
