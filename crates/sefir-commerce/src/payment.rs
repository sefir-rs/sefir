//! Payment provider abstraction, webhook signatures, and a test provider.
//!
//! Real providers (iyzico, Stripe, ...) implement [`PaymentProvider`]. The
//! module ships [`MockPaymentProvider`] for development and tests, and
//! [`verify_signature`] so adapters can reuse the same replay-resistant HMAC
//! scheme when their provider has no signature of its own.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use hmac::{Hmac, KeyInit, Mac};
use http::HeaderMap;
use sefir::Secret;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::money::{Currency, Money};

type HmacSha256 = Hmac<Sha256>;

/// Header carrying the webhook signature.
pub const SIGNATURE_HEADER: &str = "sefir-signature";
/// Maximum accepted age (or clock skew) of a signed webhook.
pub const SIGNATURE_TOLERANCE: Duration = Duration::from_secs(5 * 60);
const MAX_SIGNATURE_HEADER_BYTES: usize = 512;
const MAX_SIGNATURES: usize = 4;
const MIN_SECRET_BYTES: usize = 32;

/// Errors raised by payment providers and webhook verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaymentError {
    /// The signature is missing, malformed, or does not match.
    InvalidSignature,
    /// The signed timestamp is outside [`SIGNATURE_TOLERANCE`].
    StaleTimestamp,
    /// The body is not a valid event.
    Malformed(String),
    /// The provider rejected or failed the request.
    Provider(String),
    /// The configuration is unusable.
    Config(String),
}

impl fmt::Display for PaymentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSignature => f.write_str("invalid webhook signature"),
            Self::StaleTimestamp => f.write_str("webhook timestamp outside the allowed window"),
            Self::Malformed(reason) => write!(f, "malformed webhook: {reason}"),
            Self::Provider(reason) => write!(f, "payment provider error: {reason}"),
            Self::Config(reason) => write!(f, "invalid payment configuration: {reason}"),
        }
    }
}

impl std::error::Error for PaymentError {}

/// Lifecycle of a payment attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaymentStatus {
    /// Waiting for the provider.
    Pending,
    /// The provider confirmed the charge.
    Succeeded,
    /// The provider reported a failure; the customer may retry.
    Failed,
    /// The order was cancelled or the intent was replaced before it finished.
    Cancelled,
    /// The customer was charged but the order cannot use the payment (the order
    /// was cancelled, already paid, or the amount differed). Needs a refund.
    RefundRequired,
}

impl PaymentStatus {
    /// Stable snake_case name, also used in the database.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::RefundRequired => "refund_required",
        }
    }

    /// Every status.
    pub const ALL: [PaymentStatus; 5] = [
        Self::Pending,
        Self::Succeeded,
        Self::Failed,
        Self::Cancelled,
        Self::RefundRequired,
    ];

    /// Parses the stored name.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|status| status.as_str() == value)
    }
}

impl sefir::prelude::Schema for PaymentStatus {
    fn schema() -> serde_json::Value {
        let names: Vec<&str> = Self::ALL.iter().map(|status| status.as_str()).collect();
        serde_json::json!({ "type": "string", "enum": names })
    }
}

impl sefir::prelude::Validate for PaymentStatus {
    fn validate(&self, _path: &str, _errors: &mut sefir::ValidationErrors) {}
}

/// What the application asks the provider to charge.
#[derive(Debug, Clone)]
pub struct IntentRequest {
    /// Internal order identifier.
    pub order_id: String,
    /// Human-readable order number.
    pub order_number: String,
    /// Amount to charge, always the stored order total.
    pub amount: Money,
}

/// A payment intent created at the provider.
#[derive(Debug, Clone)]
pub struct PaymentIntent {
    /// The provider's identifier, matched against webhook events.
    pub provider_ref: String,
    /// Secret the browser or app uses to complete the payment.
    pub client_secret: Option<Secret<String>>,
}

/// What a verified webhook reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebhookKind {
    /// The charge succeeded.
    Succeeded,
    /// The charge failed.
    Failed,
}

/// A verified, provider-neutral webhook event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookEvent {
    /// Provider event identifier, unique per provider. Used for deduplication.
    pub event_id: String,
    /// What happened.
    pub kind: WebhookKind,
    /// The intent the event refers to.
    pub provider_ref: String,
    /// The amount the provider says it processed.
    pub amount: Money,
}

/// A payment provider integration.
#[async_trait]
pub trait PaymentProvider: Send + Sync {
    /// Short stable provider name stored with every payment.
    fn name(&self) -> &'static str;

    /// Creates a payment intent for an order.
    ///
    /// Called outside any database transaction. The service wraps the call in
    /// [`CommerceConfig::provider_timeout`](crate::CommerceConfig), but
    /// implementations should still set their own HTTP timeouts.
    ///
    /// # Errors
    ///
    /// Returns [`PaymentError::Provider`] when the provider fails.
    async fn create_intent(&self, request: &IntentRequest) -> Result<PaymentIntent, PaymentError>;

    /// Verifies a webhook and converts it to a provider-neutral event.
    ///
    /// Must authenticate the request (signature, timestamp) before parsing.
    ///
    /// # Errors
    ///
    /// Returns [`PaymentError::InvalidSignature`], [`PaymentError::StaleTimestamp`]
    /// or [`PaymentError::Malformed`].
    fn parse_webhook(
        &self,
        headers: &HeaderMap,
        body: &[u8],
        now: SystemTime,
    ) -> Result<WebhookEvent, PaymentError>;

    /// Returns `true` for providers that never move real money.
    fn is_test_mode(&self) -> bool {
        false
    }
}

/// Produces the signature header value for `body` at `timestamp` (Unix seconds).
///
/// # Errors
///
/// Returns [`PaymentError::Config`] when the key is unusable.
pub fn sign_payload(secret: &[u8], timestamp: u64, body: &[u8]) -> Result<String, PaymentError> {
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|_| PaymentError::Config("webhook secret is not a valid HMAC key".to_owned()))?;
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    Ok(format!(
        "t={timestamp},v1={}",
        hex_encode(&mac.finalize().into_bytes())
    ))
}

/// Verifies a `t=<unix>,v1=<hex>` signature header in constant time.
///
/// The signed message is `"{t}.{body}"`. A timestamp further than `tolerance`
/// from `now` is rejected to stop replays of captured requests.
///
/// # Errors
///
/// Returns [`PaymentError::InvalidSignature`] or [`PaymentError::StaleTimestamp`].
pub fn verify_signature(
    secret: &[u8],
    header: &str,
    body: &[u8],
    now: SystemTime,
    tolerance: Duration,
) -> Result<(), PaymentError> {
    if header.len() > MAX_SIGNATURE_HEADER_BYTES {
        return Err(PaymentError::InvalidSignature);
    }
    let mut timestamp = None;
    let mut candidates: Vec<Vec<u8>> = Vec::new();
    for part in header.split(',') {
        let Some((key, value)) = part.trim().split_once('=') else {
            continue;
        };
        match key {
            "t" => timestamp = value.parse::<u64>().ok(),
            "v1" if candidates.len() < MAX_SIGNATURES => {
                if let Some(bytes) = hex_decode(value) {
                    candidates.push(bytes);
                }
            }
            _ => {}
        }
    }
    let timestamp = timestamp.ok_or(PaymentError::InvalidSignature)?;
    let now_secs = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| PaymentError::StaleTimestamp)?
        .as_secs();
    if now_secs.abs_diff(timestamp) > tolerance.as_secs() {
        return Err(PaymentError::StaleTimestamp);
    }
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| PaymentError::InvalidSignature)?;
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    for candidate in candidates {
        if mac.clone().verify_slice(&candidate).is_ok() {
            return Ok(());
        }
    }
    Err(PaymentError::InvalidSignature)
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if text.len() & 1 == 1 || text.len() > 128 {
        return None;
    }
    let nibble = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    };
    text.as_bytes()
        .chunks(2)
        .map(|pair| Some(nibble(pair[0])? << 4 | nibble(pair[1])?))
        .collect()
}

/// A provider that never talks to a network. Development and tests only.
///
/// Webhooks are JSON objects signed with [`sign_payload`]:
///
/// ```json
/// {"id":"evt_1","type":"payment.succeeded","provider_ref":"mock_pi_...",
///  "amount_minor":1999,"currency":"TRY"}
/// ```
#[derive(Clone)]
pub struct MockPaymentProvider {
    secret: Secret<String>,
}

impl fmt::Debug for MockPaymentProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockPaymentProvider")
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MockEvent {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    provider_ref: String,
    amount_minor: i64,
    currency: Currency,
}

impl MockPaymentProvider {
    /// Creates a provider that signs and verifies with `webhook_secret`.
    ///
    /// # Errors
    ///
    /// Returns [`PaymentError::Config`] when the secret is shorter than 32 bytes.
    pub fn new(webhook_secret: Secret<String>) -> Result<Self, PaymentError> {
        if webhook_secret.expose_secret().len() < MIN_SECRET_BYTES {
            return Err(PaymentError::Config(format!(
                "the webhook secret must be at least {MIN_SECRET_BYTES} bytes"
            )));
        }
        Ok(Self {
            secret: webhook_secret,
        })
    }

    /// Signs `body` as the provider would, for simulators and tests.
    ///
    /// # Errors
    ///
    /// Returns [`PaymentError::Config`] when the key is unusable.
    pub fn sign(&self, body: &[u8], timestamp: SystemTime) -> Result<String, PaymentError> {
        let seconds = timestamp
            .duration_since(UNIX_EPOCH)
            .map_err(|_| PaymentError::Config("timestamp precedes the Unix epoch".to_owned()))?
            .as_secs();
        sign_payload(self.secret.expose_secret().as_bytes(), seconds, body)
    }
}

#[async_trait]
impl PaymentProvider for MockPaymentProvider {
    fn name(&self) -> &'static str {
        "mock"
    }

    async fn create_intent(&self, request: &IntentRequest) -> Result<PaymentIntent, PaymentError> {
        let reference = format!("mock_pi_{}", uuid::Uuid::new_v4().simple());
        Ok(PaymentIntent {
            client_secret: Some(Secret::new(format!("{reference}_secret"))),
            provider_ref: reference,
        })
        .inspect(|_| {
            tracing::debug!(order = %request.order_number, "created mock payment intent");
        })
    }

    fn parse_webhook(
        &self,
        headers: &HeaderMap,
        body: &[u8],
        now: SystemTime,
    ) -> Result<WebhookEvent, PaymentError> {
        let header = headers
            .get(SIGNATURE_HEADER)
            .and_then(|value| value.to_str().ok())
            .ok_or(PaymentError::InvalidSignature)?;
        verify_signature(
            self.secret.expose_secret().as_bytes(),
            header,
            body,
            now,
            SIGNATURE_TOLERANCE,
        )?;
        let event: MockEvent = serde_json::from_slice(body)
            .map_err(|error| PaymentError::Malformed(error.to_string()))?;
        let kind = match event.kind.as_str() {
            "payment.succeeded" => WebhookKind::Succeeded,
            "payment.failed" => WebhookKind::Failed,
            other => {
                return Err(PaymentError::Malformed(format!(
                    "unsupported event type `{other}`"
                )));
            }
        };
        if event.id.is_empty() || event.id.len() > 128 || event.provider_ref.len() > 128 {
            return Err(PaymentError::Malformed("identifier length".to_owned()));
        }
        Ok(WebhookEvent {
            event_id: event.id,
            kind,
            provider_ref: event.provider_ref,
            amount: Money::new(event.amount_minor, event.currency),
        })
    }

    fn is_test_mode(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "0123456789abcdef0123456789abcdef";

    fn provider() -> MockPaymentProvider {
        MockPaymentProvider::new(Secret::new(SECRET.to_owned())).unwrap()
    }

    fn headers(signature: &str) -> HeaderMap {
        let mut map = HeaderMap::new();
        map.insert(SIGNATURE_HEADER, signature.parse().unwrap());
        map
    }

    fn body() -> Vec<u8> {
        br#"{"id":"evt_1","type":"payment.succeeded","provider_ref":"mock_pi_1","amount_minor":1999,"currency":"TRY"}"#.to_vec()
    }

    #[test]
    fn short_secrets_are_rejected() {
        assert!(MockPaymentProvider::new(Secret::new("short".to_owned())).is_err());
    }

    #[test]
    fn a_valid_signature_parses_into_an_event() {
        let provider = provider();
        let now = SystemTime::now();
        let signature = provider.sign(&body(), now).unwrap();
        let event = provider
            .parse_webhook(&headers(&signature), &body(), now)
            .unwrap();
        assert_eq!(event.event_id, "evt_1");
        assert_eq!(event.kind, WebhookKind::Succeeded);
        assert_eq!(event.amount, Money::new(1_999, Currency::Try));
    }

    #[test]
    fn tampered_bodies_and_wrong_keys_are_rejected() {
        let provider = provider();
        let now = SystemTime::now();
        let signature = provider.sign(&body(), now).unwrap();
        let mut tampered = body();
        tampered[20] ^= 1;
        assert_eq!(
            provider.parse_webhook(&headers(&signature), &tampered, now),
            Err(PaymentError::InvalidSignature)
        );
        let other = MockPaymentProvider::new(Secret::new("f".repeat(32))).unwrap();
        let foreign = other.sign(&body(), now).unwrap();
        assert_eq!(
            provider.parse_webhook(&headers(&foreign), &body(), now),
            Err(PaymentError::InvalidSignature)
        );
    }

    #[test]
    fn missing_or_garbled_headers_are_rejected() {
        let provider = provider();
        let now = SystemTime::now();
        assert_eq!(
            provider.parse_webhook(&HeaderMap::new(), &body(), now),
            Err(PaymentError::InvalidSignature)
        );
        for bad in [
            "",
            "v1=zz",
            "t=abc,v1=00",
            "t=1",
            "garbage",
            &"a".repeat(600),
        ] {
            assert!(
                provider.parse_webhook(&headers(bad), &body(), now).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn old_and_future_timestamps_are_rejected() {
        let provider = provider();
        let now = SystemTime::now();
        let old = provider
            .sign(&body(), now - Duration::from_secs(600))
            .unwrap();
        assert_eq!(
            provider.parse_webhook(&headers(&old), &body(), now),
            Err(PaymentError::StaleTimestamp)
        );
        let future = provider
            .sign(&body(), now + Duration::from_secs(600))
            .unwrap();
        assert_eq!(
            provider.parse_webhook(&headers(&future), &body(), now),
            Err(PaymentError::StaleTimestamp)
        );
        let fresh = provider
            .sign(&body(), now - Duration::from_secs(299))
            .unwrap();
        assert!(
            provider
                .parse_webhook(&headers(&fresh), &body(), now)
                .is_ok()
        );
    }

    #[test]
    fn unknown_event_types_and_extra_fields_are_malformed() {
        let provider = provider();
        let now = SystemTime::now();
        for raw in [
            r#"{"id":"e","type":"payment.refunded","provider_ref":"p","amount_minor":1,"currency":"TRY"}"#,
            r#"{"id":"e","type":"payment.failed","provider_ref":"p","amount_minor":1,"currency":"TRY","x":1}"#,
            r#"{"id":"e","type":"payment.failed","provider_ref":"p","amount_minor":1,"currency":"XXX"}"#,
            "not json",
        ] {
            let signature = provider.sign(raw.as_bytes(), now).unwrap();
            assert!(
                matches!(
                    provider.parse_webhook(&headers(&signature), raw.as_bytes(), now),
                    Err(PaymentError::Malformed(_))
                ),
                "{raw}"
            );
        }
    }

    #[test]
    fn hex_roundtrips_and_rejects_bad_input() {
        let bytes = [0u8, 1, 0xab, 0xff];
        assert_eq!(hex_decode(&hex_encode(&bytes)).unwrap(), bytes);
        assert!(hex_decode("abc").is_none());
        assert!(hex_decode("zz").is_none());
        assert!(hex_decode(&"aa".repeat(100)).is_none());
    }

    #[tokio::test]
    async fn intents_get_unique_references() {
        let provider = provider();
        let request = IntentRequest {
            order_id: "o".to_owned(),
            order_number: "ORD-1".to_owned(),
            amount: Money::new(100, Currency::Try),
        };
        let a = provider.create_intent(&request).await.unwrap();
        let b = provider.create_intent(&request).await.unwrap();
        assert_ne!(a.provider_ref, b.provider_ref);
        assert!(a.provider_ref.starts_with("mock_pi_"));
        assert!(provider.is_test_mode());
    }

    #[test]
    fn status_names_roundtrip() {
        for status in PaymentStatus::ALL {
            assert_eq!(PaymentStatus::parse(status.as_str()), Some(status));
        }
    }
}
