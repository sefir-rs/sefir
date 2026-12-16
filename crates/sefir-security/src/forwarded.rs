//! RFC 7239 `Forwarded` parsing and the handler-facing [`ClientIp`] extractor.

use std::convert::Infallible;
use std::net::IpAddr;
use std::ops::Deref;

use axum::extract::{FromRequestParts, OptionalFromRequestParts};
use axum::http::{HeaderMap, request::Parts};
use ipnet::IpNet;
use sefir_core::ApiError;

/// The client address resolved by the security middleware.
///
/// The value respects `Security::trusted_proxies`: forwarded headers are only
/// consulted when the direct peer is a trusted proxy. From an untrusted peer
/// the direct socket address is used and forwarding headers are ignored.
///
/// Extract it in a handler with `ClientIp(ip): ClientIp` or
/// `client: Option<ClientIp>` (useful in tests where no peer address is set).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientIp(
    /// Canonicalized client IP address.
    pub IpAddr,
);

impl ClientIp {
    /// Creates a client-IP value from an address.
    #[must_use]
    pub const fn new(ip: IpAddr) -> Self {
        Self(ip)
    }

    /// Returns the canonicalized client IP address.
    #[must_use]
    pub const fn ip(self) -> IpAddr {
        self.0
    }
}

impl From<IpAddr> for ClientIp {
    fn from(ip: IpAddr) -> Self {
        Self(ip.to_canonical())
    }
}

impl Deref for ClientIp {
    type Target = IpAddr;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::fmt::Display for ClientIp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl<S> FromRequestParts<S> for ClientIp
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts.extensions.get::<ClientIp>().copied().ok_or_else(|| {
            ApiError::internal("The client IP address is not available for this request.")
        })
    }
}

impl<S> OptionalFromRequestParts<S> for ClientIp
where
    S: Send + Sync,
{
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> Result<Option<Self>, Self::Rejection> {
        Ok(parts.extensions.get::<ClientIp>().copied())
    }
}

#[derive(Debug, Default)]
struct ForwardedElement {
    for_node: Option<String>,
    proto: Option<String>,
}

/// Resolves the client IP from `Forwarded` (preferred when present) or
/// `X-Forwarded-For`, for a trusted direct peer. Malformed input falls back to
/// `direct_peer`, which can only make limits stricter.
pub(crate) fn resolve_client_ip(
    headers: &HeaderMap,
    direct_peer: IpAddr,
    trusted_proxies: &[IpNet],
) -> IpAddr {
    if headers.contains_key("forwarded") {
        return forwarded_header_client_ip(headers, direct_peer, trusted_proxies);
    }
    forwarded_client_ip(headers, direct_peer, trusted_proxies)
}

pub(crate) fn forwarded_header_client_ip(
    headers: &HeaderMap,
    direct_peer: IpAddr,
    trusted_proxies: &[IpNet],
) -> IpAddr {
    let Some(elements) = parse_forwarded_headers(headers) else {
        return direct_peer;
    };
    let mut chain = Vec::with_capacity(elements.len());
    for element in &elements {
        let Some(raw) = element.for_node.as_deref() else {
            continue;
        };
        let Some(address) = parse_for_node(raw) else {
            return direct_peer;
        };
        chain.push(address);
    }
    if chain.is_empty() {
        return direct_peer;
    }
    for address in chain.iter().rev() {
        if !is_trusted_proxy(trusted_proxies, *address) {
            return *address;
        }
    }
    chain.first().copied().unwrap_or(direct_peer)
}

/// Returns `true` only when `Forwarded` carries at least one `proto` parameter
/// and every provided `proto` value is the single unambiguous value `https`.
pub(crate) fn forwarded_header_proto_is_https(headers: &HeaderMap) -> bool {
    let Some(elements) = parse_forwarded_headers(headers) else {
        return false;
    };
    let mut saw_proto = false;
    for element in &elements {
        if let Some(proto) = element.proto.as_deref() {
            saw_proto = true;
            if !proto.eq_ignore_ascii_case("https") {
                return false;
            }
        }
    }
    saw_proto
}

/// Parses all `Forwarded` header lines into elements. Returns `None` when any
/// line is malformed so the caller can fail closed.
fn parse_forwarded_headers(headers: &HeaderMap) -> Option<Vec<ForwardedElement>> {
    let mut elements = Vec::new();
    for value in headers.get_all("forwarded") {
        let Ok(text) = value.to_str() else {
            return None;
        };
        parse_forwarded_value(text, &mut elements)?;
    }
    Some(elements)
}

fn parse_forwarded_value(text: &str, elements: &mut Vec<ForwardedElement>) -> Option<()> {
    let bytes = text.as_bytes();
    let mut index = 0;
    skip_ows(bytes, &mut index);
    if index == bytes.len() {
        return Some(());
    }
    loop {
        let mut element = ForwardedElement::default();
        loop {
            let name = parse_token(bytes, &mut index)?;
            skip_ows(bytes, &mut index);
            if bytes.get(index) != Some(&b'=') {
                return None;
            }
            index += 1;
            skip_ows(bytes, &mut index);
            let value = parse_value(bytes, &mut index)?;
            let name = name.to_ascii_lowercase();
            if name == "for" {
                if element.for_node.replace(value).is_some() {
                    return None;
                }
            } else if name == "proto" && element.proto.replace(value).is_some() {
                return None;
            }
            skip_ows(bytes, &mut index);
            match bytes.get(index) {
                Some(b';') => {
                    index += 1;
                    skip_ows(bytes, &mut index);
                    if matches!(bytes.get(index), None | Some(b',')) {
                        return None;
                    }
                }
                Some(b',') => {
                    index += 1;
                    skip_ows(bytes, &mut index);
                    if index == bytes.len() {
                        return None;
                    }
                    break;
                }
                None => {
                    elements.push(element);
                    return Some(());
                }
                _ => return None,
            }
        }
        elements.push(element);
    }
}

fn skip_ows(bytes: &[u8], index: &mut usize) {
    while matches!(bytes.get(*index), Some(b' ' | b'\t')) {
        *index += 1;
    }
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn parse_token(bytes: &[u8], index: &mut usize) -> Option<String> {
    let start = *index;
    while bytes.get(*index).copied().is_some_and(is_token_byte) {
        *index += 1;
    }
    if *index == start {
        return None;
    }
    std::str::from_utf8(&bytes[start..*index])
        .ok()
        .map(str::to_owned)
}

fn parse_value(bytes: &[u8], index: &mut usize) -> Option<String> {
    if bytes.get(*index) == Some(&b'"') {
        *index += 1;
        let mut out = Vec::new();
        loop {
            let byte = *bytes.get(*index)?;
            *index += 1;
            match byte {
                b'"' => {
                    return String::from_utf8(out).ok();
                }
                b'\\' => {
                    let escaped = *bytes.get(*index)?;
                    *index += 1;
                    if escaped.is_ascii_control() {
                        return None;
                    }
                    out.push(escaped);
                }
                byte if byte.is_ascii_control() => return None,
                byte => out.push(byte),
            }
        }
    }
    let start = *index;
    while let Some(byte) = bytes.get(*index).copied() {
        if byte.is_ascii_control() || matches!(byte, b' ' | b'\t' | b';' | b',' | b'"') {
            break;
        }
        *index += 1;
    }
    if *index == start {
        return None;
    }
    std::str::from_utf8(&bytes[start..*index])
        .ok()
        .map(str::to_owned)
}

/// Parses a `for` node value: IPv4, bracketed/unbracketed IPv6, optional port.
fn parse_for_node(raw: &str) -> Option<IpAddr> {
    let raw = raw.trim();
    if raw.is_empty() || raw.eq_ignore_ascii_case("unknown") || raw.starts_with('_') {
        return None;
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let (address, tail) = rest.split_once(']')?;
        let ip = address.parse::<IpAddr>().ok()?;
        if !tail.is_empty() {
            let port = tail.strip_prefix(':')?;
            validate_port(port)?;
        }
        return Some(ip.to_canonical());
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Some(ip.to_canonical());
    }
    let (address, port) = raw.rsplit_once(':')?;
    validate_port(port)?;
    let ip = address.parse::<std::net::Ipv4Addr>().ok()?;
    Some(IpAddr::V4(ip))
}

fn validate_port(port: &str) -> Option<()> {
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let port = port.parse::<u16>().ok()?;
    (port > 0).then_some(())
}

fn is_trusted_proxy(trusted_proxies: &[IpNet], peer: IpAddr) -> bool {
    trusted_proxies
        .iter()
        .any(|network| network.contains(&peer))
}

/// Resolves the client address from `X-Forwarded-For` for a trusted direct
/// peer. Entries are consumed right to left, skipping trusted proxy hops, so
/// values prepended by the client are never selected.
fn forwarded_client_ip(
    headers: &HeaderMap,
    direct_peer: IpAddr,
    trusted_proxies: &[IpNet],
) -> IpAddr {
    let mut chain = Vec::new();
    for value in headers.get_all("x-forwarded-for") {
        let Ok(value) = value.to_str() else {
            return direct_peer;
        };
        for token in value.split(',') {
            let token = token.trim();
            if token.is_empty() {
                return direct_peer;
            }
            let Ok(address) = token.parse::<IpAddr>() else {
                return direct_peer;
            };
            chain.push(address.to_canonical());
        }
    }

    for address in chain.iter().rev() {
        if !is_trusted_proxy(trusted_proxies, *address) {
            return *address;
        }
    }
    chain.first().copied().unwrap_or(direct_peer)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use axum::http::HeaderValue;

    use super::*;

    fn networks() -> Vec<IpNet> {
        vec![
            "10.0.0.0/8".parse().expect("cidr"),
            "fd00::/8".parse().expect("cidr"),
        ]
    }

    fn ip4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn header_map(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                axum::http::HeaderName::from_static(name),
                HeaderValue::from_static(value),
            );
        }
        map
    }

    #[test]
    fn parses_for_nodes_with_ports_and_ipv6() {
        assert_eq!(parse_for_node("192.0.2.43"), Some(ip4(192, 0, 2, 43)));
        assert_eq!(parse_for_node("192.0.2.43:47011"), Some(ip4(192, 0, 2, 43)));
        assert_eq!(
            parse_for_node("[2001:db8:cafe::17]:4711"),
            Some(IpAddr::V6(
                "2001:db8:cafe::17".parse::<Ipv6Addr>().expect("v6")
            ))
        );
        assert_eq!(
            parse_for_node("2001:db8::1"),
            Some(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().expect("v6")))
        );
        assert_eq!(parse_for_node("unknown"), None);
        assert_eq!(parse_for_node("_hidden"), None);
        assert_eq!(parse_for_node("192.0.2.43:99999"), None);
    }

    #[test]
    fn forwarded_walks_right_to_left_and_skips_trusted_proxies() {
        let headers = header_map(&[(
            "forwarded",
            "for=1.2.3.4, for=198.51.100.10;proto=https, for=10.0.0.4;proto=https",
        )]);
        assert_eq!(
            forwarded_header_client_ip(&headers, ip4(10, 0, 0, 5), &networks()),
            ip4(198, 51, 100, 10)
        );
        assert!(forwarded_header_proto_is_https(&headers));

        let quoted = header_map(&[(
            "forwarded",
            "for=1.2.3.4;proto=https, for=\"[2001:db8::5]:4711\";proto=https, for=\"10.0.0.4\";proto=https",
        )]);
        assert_eq!(
            forwarded_header_client_ip(&quoted, ip4(10, 0, 0, 5), &networks()),
            IpAddr::V6("2001:db8::5".parse::<Ipv6Addr>().expect("v6"))
        );

        // Repeated proto values with a different hop protocol fail closed.
        let mixed = header_map(&[(
            "forwarded",
            "for=198.51.100.10;proto=https, for=10.0.0.4;proto=http",
        )]);
        assert!(!forwarded_header_proto_is_https(&mixed));
    }

    #[test]
    fn malformed_forwarded_falls_back_to_direct_peer() {
        for value in [
            "for=",
            "for=192.0.2.1;",
            "for=192.0.2.1,,for=192.0.2.2",
            "for=192.0.2.1;for=192.0.2.2",
            "for=\"192.0.2.1",
            "for=192.0.2.1;proto",
            "for=not-an-ip",
            ";proto=https",
        ] {
            let headers = header_map(&[("forwarded", value)]);
            assert_eq!(
                forwarded_header_client_ip(&headers, ip4(10, 0, 0, 5), &networks()),
                ip4(10, 0, 0, 5),
                "value `{value}` must fall back to the direct peer"
            );
            assert!(
                !forwarded_header_proto_is_https(&headers),
                "value `{value}`"
            );
        }
    }

    #[test]
    fn resolve_prefers_forwarded_over_x_forwarded_for() {
        let headers = header_map(&[
            ("forwarded", "for=198.51.100.10;proto=https"),
            ("x-forwarded-for", "203.0.113.9"),
        ]);
        assert_eq!(
            resolve_client_ip(&headers, ip4(10, 0, 0, 5), &networks()),
            ip4(198, 51, 100, 10)
        );
    }

    #[test]
    fn multiple_forwarded_header_lines_are_combined() {
        let headers = header_map(&[
            ("forwarded", "for=198.51.100.10;proto=https"),
            ("forwarded", "for=10.0.0.4;proto=https"),
        ]);
        assert_eq!(
            forwarded_header_client_ip(&headers, ip4(10, 0, 0, 5), &networks()),
            ip4(198, 51, 100, 10)
        );
        assert!(forwarded_header_proto_is_https(&headers));
    }
}
