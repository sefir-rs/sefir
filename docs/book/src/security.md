# Security baseline

`App::new()` applies `Security::default()`: security headers (CSP
`frame-ancestors 'none'`, nosniff, frame denial, referrer/permissions policy,
COOP/CORP), URI/header limits, a 2 MiB body limit, a 30-second timeout, and
panic catching into sanitized `500` Problem Details.

Harden a production deployment:

```rust
# extern crate sefir;
use std::time::Duration;
use sefir::prelude::*;

let security = Security::new()
    .allowed_hosts(["api.example.com"])
    .cors(
        Cors::new()
            .allow_origin("https://app.example.com")
            .allow_methods(["GET", "POST"])
            .allow_headers(["authorization", "content-type"]),
    )
    .trusted_proxies(["10.0.0.0/8"])
    .max_body_bytes(256 * 1024)
    .max_concurrency(1_024)
    .request_timeout(Duration::from_secs(15))
    .rate_limit(RateLimit::new(600, Duration::from_secs(60)))
    .headers(HeaderPolicy {
        hsts: Some(Hsts::new(Duration::from_secs(31_536_000)).include_subdomains(true)),
        ..HeaderPolicy::default()
    })
    .assume_https(true);
```

Call `app.validate_production()?` at startup when running in production. It
fails closed on an empty host allowlist, disabled timeout, missing global rate
limit, disabled CSP/nosniff/HSTS, missing HTTPS detection, enabled docs,
unprotected MCP, local-development session cookies, disabled JWT `typ`
validation, excessive JWT leeway, and auth without an audit sink.

For multiple instances use the optional `redis` feature and shared rate
limiters:

```rust,no_run
# extern crate sefir;
use std::sync::Arc;
use std::time::Duration;
use sefir::prelude::*;

# async fn build() -> Result<(), Box<dyn std::error::Error>> {
let limiter = RedisRateLimit::connect("redis://localhost:6379", 600, Duration::from_secs(60)).await?;
let security = Security::new().rate_limiter(Arc::new(limiter));
# let _ = security;
# Ok(())
# }
```

Rate-limiter backend failures fail closed with `503 rate_limit_unavailable`.

Other controls:

- `Secret<T>` redacts `Debug`/`Display`/`Serialize` and zeroizes on drop.
- `SafeHttpClient` (`client` feature) is an SSRF-resistant outbound HTTP
  client: HTTPS-only by default, public-address-only DNS validation, IP
  pinning, re-validated redirects, no proxy env vars, bounded time/size.
- Per-route body limits: `#[post("/imports", body_limit = 65_536)]`.
- `cargo deny`/`cargo audit` policies; see `SECURITY.md` and
  `docs/security/threat-model.md`.
