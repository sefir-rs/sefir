# ADR-0005: Trusted proxy and forwarded-header model

- **Status:** Accepted
- **Date:** 2026-12-16
- **Deciders:** Sefir maintainers

## Context

Behind a TLS-terminating reverse proxy or load balancer, the direct TCP peer is
the proxy, not the client. Two security decisions need the real client:

- rate limiting should key on the client, not collapse every user into the
  proxy's bucket;
- HSTS should be emitted only when the original request used HTTPS.

Forwarding headers are attacker-controlled unless the direct peer is trusted,
and even a trusted proxy often preserves values supplied by the client. A
naive "take the first `X-Forwarded-For` entry" or "trust any
`X-Forwarded-Proto: https`" model enables trivial rate-limit bypass and HSTS
spoofing.

## Decision

1. **Trust is opt-in and peer-based.** `Security::trusted_proxies([...])`
   accepts CIDR ranges. Forwarded headers are ignored completely unless the
   direct peer address from `ConnectInfo<SocketAddr>` is inside one of those
   ranges. Addresses are canonicalized (IPv4-mapped IPv6 becomes IPv4) before
   matching.
2. **Client address resolution (`X-Forwarded-For`).**
   - All `X-Forwarded-For` header instances are read in order and parsed as
     comma-separated plain IP addresses.
   - Any empty or unparseable entry discards the whole forwarding chain and
     falls back to the direct peer address.
   - The chain is walked **right to left**. Addresses inside trusted ranges are
     skipped; the first untrusted address is the client and becomes the
     rate-limit key. If every hop is trusted, the leftmost address is used.
   - If the header is absent, the direct peer is used.
3. **HTTPS detection (`X-Forwarded-Proto`).**
   - If `assume_https(true)` is configured, every request is considered HTTPS.
   - Otherwise an `https` URI scheme is accepted when present.
   - Forwarding data is used only for a trusted direct peer and only when
     exactly one `X-Forwarded-Proto` header with exactly one token (`http` or
     `https`) is present. Comma-separated lists, repeated headers, and unknown
     values are ignored (treated as not HTTPS).
4. **Unsupported headers.** RFC 7239 `Forwarded` and other `X-Forwarded-*`
   headers (`Host`, `Port`, `Prefix`) are not parsed. Applications must not
   assume they are honored anywhere.
5. **Fallback direction is strict.** Every malformed or ambiguous forwarding
   input either ignores the headers or falls back to the direct peer, which can
   only make rate limiting stricter. It never creates a new bucket or enables
   HSTS.

## Rationale

- A client can prepend arbitrary entries to `X-Forwarded-For`, but it cannot
  remove the real client address that the trusted edge proxy appends at the
  right. Walking right to left reaches the real client before any prepended
  value.
- Rate limiting by proxy address under malformed headers is fail-closed for the
  limiter: abusers sharing a proxy may collide, but no one gets a fresh bucket
  by sending garbage.
- Requiring a single `X-Forwarded-Proto` token avoids trusting the leftmost
  value of a mixed multi-hop chain, which may have come from the client.

## Consequences

- Proxies must be configured to append/sanitize `X-Forwarded-For` and to set a
  single `X-Forwarded-Proto` value. Misconfigured proxies weaken the guarantees;
  the trust list must therefore contain only infrastructure the operator
  controls.
- `X-Forwarded-Proto: https, http` chains do not enable HSTS automatically; use
  `assume_https(true)` on a deployment where every path is TLS-terminated.
- Handlers extracting `ConnectInfo<SocketAddr>` still see the proxy peer
  address; only the security middleware derives the forwarded client address.
  A first-class client-IP extension for handlers can be added later without
  changing the trust rules.
- The parser intentionally supports fewer header formats than RFC 7239. Support
  for `Forwarded` can be added as a separate, equally strict parser with its
  own tests.
