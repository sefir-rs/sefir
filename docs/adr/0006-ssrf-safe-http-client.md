# ADR-0006: SSRF-safe outbound HTTP client

- **Status:** Accepted
- **Date:** 2026-12-16
- **Deciders:** Sefir maintainers

## Context

Server-side request forgery is a common API risk: an attacker influences a URL
that the server fetches (webhooks, previews, imports, callbacks) and reaches
internal services, cloud metadata endpoints, or localhost. The classic bypasses
are redirects, alternate IP encodings, IPv6 forms, DNS rebinding between
validation and connection, environment-configured proxies, and unbounded
responses.

Sefir needs an outbound client that is safe by default and reusable across
future auth (OIDC/JWKS) and webhook features.

## Decision

`sefir-security` provides `SafeHttpClient` behind the optional `client` feature
(also exposed as facade feature `client`). It uses `reqwest` 0.13 with rustls
and disables default features (no native TLS, no system proxies, no automatic
redirects).

1. **Strict URL validation before any I/O.**
   - Absolute URL required; userinfo (`user:pass@`) rejected.
   - Schemes: `https` only by default; `http` requires `allow_http(true)`.
   - Ports: `443` and `80` by default, extendable with `allow_port` or
     `allowed_ports`. A port is checked even when the scheme is otherwise
     allowed.
   - Optional exact host allowlist (`allowed_hosts`), checked on every hop.
2. **Address classification (`is_public_ip`).**
   - IPv4-mapped IPv6 is canonicalized to IPv4 first.
   - IPv4 rejects unspecified, private, loopback, CGNAT, link-local (including
     `169.254.169.254`), IETF protocol assignments, TEST-NET documentation
     ranges, 6to4 relay anycast, benchmarking, multicast, reserved, and
     broadcast ranges.
   - IPv6 accepts only global unicast `2000::/3` and removes known special-use
     prefixes inside it: Teredo, benchmarking, ORCHID/ORCHIDv2, documentation
     (`2001:db8::/32`, `3fff::/20`), and 6to4 (`2002::/16`). NAT64
     (`64:ff9b::/96`), unique-local, link-local, multicast, loopback, and
     unspecified addresses fall outside the accepted prefix.
   - `allow_private_networks(true)` is an explicit escape hatch for controlled
     internal networks and tests. Host/port checks still apply.
3. **DNS validation and pinning.**
   - For a hostname, resolve once with Tokio. If any returned address is
     non-public (and private networks are not allowed), reject the request.
   - Select one verified address and pin `host -> address` in the per-request
     `reqwest::Client` via `ClientBuilder::resolve`. The client's resolver is
     not consulted again for that hop, closing the DNS-rebinding window between
     validation and connection.
   - IP-literal URLs skip resolution and are classified directly.
4. **No ambient network configuration.** Proxy environment variables, system
   proxy settings, and automatic redirect following are disabled. Responses are
   streamed and aborted when the configured byte limit is exceeded.
5. **Manual, re-validated redirects.** 301/302/303/307/308 responses with a
   `Location` are followed up to `max_redirects` (default 3, zero disables).
   The next URL goes through the full URL, host, port, DNS, and IP validation
   again. 303 always becomes GET; 301/302 on POST become GET; 307/308 preserve
   method and body.
6. **Limits.** Defaults: 2 MiB response body, 10 s per-hop timeout, 5 s connect
   timeout. Violations return typed errors (`ResponseTooLarge`,
   `RedirectLimitExceeded`, `BlockedAddress`, `PortNotAllowed`,
   `HostNotAllowed`, and so on). Error variants avoid including resolved
   internal addresses.

## Alternatives considered

- **Validate then use a normal client.** Simple, but leaves a DNS-rebinding
  window and lets environment proxies bypass checks.
- **Custom HTTP/TLS stack.** Rejected by the project's no-custom-transport
  principle; parsing and TLS are security-sensitive and already maintained
  upstream.
- **Automatic redirects with a custom policy callback only.** Harder to
  guarantee DNS pinning and size/method semantics uniformly across hops;
  manual redirect handling makes every hop's checks explicit and testable.
- **A single pooled client with a custom DNS resolver.** Better for throughput
  but requires a resolver abstraction and cache with TTL/rebinding semantics.
  Deferred until benchmarks justify it.

## Consequences

- Each hop builds a fresh `reqwest::Client`, so HTTP connection pooling is not
  reused across calls. This favors correctness in the first release; a
  validated resolver cache can be added later without weakening checks.
- The API currently exposes `get` and `post_json` and sends no caller-supplied
  headers or credentials. When headers are added, cross-origin redirects must
  strip sensitive headers; that rule is recorded here for the future change.
- `allow_private_networks(true)` and `allow_http(true)` must be treated as
  security-sensitive configuration in reviews. Production preflight should
  eventually flag them.
- The special-purpose IP list needs periodic review as IANA registries change;
  tests pin the current blocked and allowed ranges.
