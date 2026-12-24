# ADR-0032: Field service module (`sefir-fieldservice`)

- **Status:** Accepted
- **Date:** 2026-12-24
- **Deciders:** Sefir maintainers

## Context

Companies that send technicians to customers need the same hard parts each
time: a work order lifecycle, quotes that can be accepted exactly once, a
calendar that cannot double-book, billing that matches what was agreed, and a
way to show a technician's whereabouts without turning the product into a
tracking tool. Location is personal data about workers, so its rules must be
explicit, enforced in one place, and testable.

## Decision

- **One company, many technicians.** There is no multi-tenant model. A
  marketplace of competing companies can be layered on later.
- **Work orders** have seven states and eleven allowed transitions. Work that
  has started cannot be cancelled. Quoting after approval is not possible; a
  rejected quote returns the order to `requested`.
- **Quotes and invoices** keep their own price snapshot and reuse
  `sefir-commerce` money, tax, and payment types. An invoice may exceed the
  accepted quote by a configured tolerance (10 % by default) and only for
  completed, non-warranty work. At most one live invoice exists per order.
- **Dispatch** locks the technician row and re-checks overlap inside the
  transaction, and a partial unique index plus `CHECK` constraints keep
  scheduled work consistent. Suggestions rank free technicians first, then the
  nearest by straight-line distance from a fixed home base, then rating.
- **Views depend on the viewer.** Customers cannot see other customers' orders
  (they read as not found). Technicians never receive prices, quotes, invoices,
  or customer account ids. Customers never receive their own account id back
  or internal notes.
- **Location privacy.**
  1. A technician chooses `per_order` (default) or `blocked`.
  2. Under `per_order`, the technician allows sharing for individual jobs. A
     position is shown only for an allowed job, only while that job is
     `scheduled` and the technician has set off, and only while the position is
     fresh (default 15 minutes).
  3. Starting work, unscheduling, cancelling, or finishing deletes the
     permission. `blocked` deletes every permission and the stored position at
     once, and unblocking does not bring old permissions back.
  4. Only the latest position per technician is stored, and it is not stored at
     all without a matching permission. A sweeper deletes stale rows.
  5. The customer endpoint answers `shared: false` for every reason, so it
     does not reveal whether a technician blocked sharing.
  6. Administrators get no live position. Dispatch uses fixed home bases.
  7. **Presence** (`unassigned`, `scheduled`, `en_route`, `on_site`,
     `finished`) is derived from the order, never from the position, and is
     shown in every list whatever the sharing settings are.
- **Payments** follow the commerce rules: authenticated before parsing,
  deduplicated by event id, amount-checked, and anything that cannot be applied
  (wrong amount, voided invoice) becomes `refund_required`.
- **Reviews** are one per completed visit and update a running rating total on
  the technician under a row lock.
- **Warranty** days are copied from the service when the request is created.
  A claim is possible on completed original work inside its warranty window;
  accepting it creates an approved, urgent follow-up that cannot be invoiced.
- **Schema** is idempotent and lock-free once complete, like `sefir-commerce`.

## Out of scope

Multi-company marketplaces, recurring maintenance contracts, parts inventory,
live turn-by-turn routing, push notifications, and refunds and returns.

## Consequences

- Integration tests need PostgreSQL (`DATABASE_URL`) and skip without it; CI
  provides a service container.
- Straight-line distance and a fixed assumed speed are estimates, not routing.
- The module depends on `sefir-commerce` for money and payment types.
