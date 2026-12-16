# Routing and extractors

Routes use attribute macros and explicit registration:

```rust
use sefir::prelude::*;

#[get("/health", tag = "system")]
async fn health() -> Json<&'static str> {
    Json("ok")
}

let app = App::new().routes(routes![health]);
```

Handler options include `status = 201`, `body_limit = 65_536`, `tag`,
`summary`, `description`, `operation_id`, `security`, `hidden`, `body`, and
`response`.

Extractors turn invalid input into Problem Details responses:

- `Json<T>` — JSON request body
- `Validated<Json<T>>` / `Validated<Query<T>>` — runs `Validate`
- `Query<T>`, `Path<T>`, `State<T>`
- `AuthUser`, `OptionalAuthUser` (feature `auth`)
- `ClientIp` — resolved client address honoring `trusted_proxies`
- `Preconditions` — `If-Match` / `If-None-Match` (feature `data`)
- `Tx` — per-request database transaction (feature `data`)

`ClientIp` uses `Forwarded` (RFC 7239) when present, otherwise
`X-Forwarded-For`, only when the direct peer is in
`Security::trusted_proxies`. Malformed forwarding data falls back to the
direct peer address.
