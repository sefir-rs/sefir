//! In-memory fixed-window rate limiting keyed by peer address.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use sefir_core::ConfigError;

/// Outcome of a rate-limit check from any [`RateLimiter`] backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitDecision {
    /// Whether the request may proceed.
    pub allowed: bool,
    /// Configured maximum requests in the window.
    pub limit: u32,
    /// Requests remaining in the current window.
    pub remaining: u32,
    /// Seconds until the current window resets.
    pub reset_after_secs: u64,
}

/// Error returned when a rate-limit backend (for example Redis) cannot be
/// reached. The middleware fails closed with `503 rate_limit_unavailable`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimitError {
    message: String,
}

impl RateLimitError {
    /// Creates a backend error with a diagnostic message.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for RateLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RateLimitError {}

/// Asynchronous rate-limit backend keyed by client IP address.
///
/// Implement this trait to plug a shared store (see [`crate::RedisRateLimit`]
/// behind the `redis` feature) into `Security::rate_limiter(...)`. Backend
/// failures must return [`RateLimitError`]; the middleware fails closed.
#[async_trait]
pub trait RateLimiter: Send + Sync + fmt::Debug {
    /// Checks and consumes one request for `key`.
    async fn check(&self, key: Option<IpAddr>) -> Result<RateLimitDecision, RateLimitError>;
}

#[async_trait]
impl RateLimiter for RateLimit {
    async fn check(&self, key: Option<IpAddr>) -> Result<RateLimitDecision, RateLimitError> {
        Ok(match self.check_local(key) {
            Ok(headers) => RateLimitDecision {
                allowed: true,
                limit: headers.limit,
                remaining: headers.remaining,
                reset_after_secs: headers.reset_after_secs,
            },
            Err(rejection) => RateLimitDecision {
                allowed: false,
                limit: rejection.limit,
                remaining: 0,
                reset_after_secs: rejection.reset_after_secs,
            },
        })
    }
}

/// Upper bound on tracked rate-limit keys (distinct peer addresses).
///
/// When the table is full, unknown keys are rejected until expired buckets are
/// pruned. This bounds memory use under address-spraying attacks.
const MAX_TRACKED_KEYS: usize = 100_000;

/// An in-memory fixed-window rate limit.
///
/// Clones share the same counter state, so configure one `RateLimit` value on
/// `Security` and let it be cloned into requests. Requests are keyed by the
/// direct peer IP address supplied by the server (`ConnectInfo<SocketAddr>`).
/// Forwarded client-IP headers are ignored until trusted-proxy support is
/// enabled, so clients cannot rotate a spoofed header to bypass the limit.
///
/// This limiter is process-local. A multi-instance deployment needs a shared
/// limiter (planned Redis adapter) in addition to local protection.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
/// use sefir_security::RateLimit;
///
/// let limit = RateLimit::new(120, Duration::from_secs(60));
/// assert_eq!(limit.max_requests(), 120);
/// ```
#[derive(Debug, Clone)]
pub struct RateLimit {
    max_requests: u32,
    window: Duration,
    state: Arc<Mutex<State>>,
}

#[derive(Debug)]
struct State {
    buckets: HashMap<Option<IpAddr>, Bucket>,
    last_prune: Instant,
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    start: Instant,
    count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RateHeaders {
    pub(crate) limit: u32,
    pub(crate) remaining: u32,
    pub(crate) reset_after_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RateRejection {
    pub(crate) limit: u32,
    pub(crate) reset_after_secs: u64,
}

impl RateLimit {
    /// Creates a limit allowing `max_requests` requests per connection peer per
    /// `window`.
    ///
    /// # Panics
    ///
    /// Panics if `max_requests` is zero or `window` is zero. These are
    /// startup-time configuration mistakes; use a positive value and duration.
    #[must_use]
    pub fn new(max_requests: u32, window: Duration) -> Self {
        Self::try_new(max_requests, window).unwrap_or_else(|error| panic!("{error}"))
    }

    /// Fallible variant of [`RateLimit::new`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `max_requests` is zero or `window` is zero.
    pub fn try_new(max_requests: u32, window: Duration) -> Result<Self, ConfigError> {
        if max_requests == 0 {
            return Err(ConfigError::new("rate limit max_requests must be positive"));
        }
        if window.is_zero() {
            return Err(ConfigError::new("rate limit window must be positive"));
        }
        Ok(Self {
            max_requests,
            window,
            state: Arc::new(Mutex::new(State {
                buckets: HashMap::new(),
                last_prune: Instant::now(),
            })),
        })
    }

    /// Returns the number of requests allowed per window.
    #[must_use]
    pub fn max_requests(&self) -> u32 {
        self.max_requests
    }

    /// Returns the length of the rate-limit window.
    #[must_use]
    pub fn window(&self) -> Duration {
        self.window
    }

    pub(crate) fn check_local(&self, key: Option<IpAddr>) -> Result<RateHeaders, RateRejection> {
        self.check_at(Instant::now(), key)
    }

    fn check_at(&self, now: Instant, key: Option<IpAddr>) -> Result<RateHeaders, RateRejection> {
        let mut state = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                // A panic while holding the limiter lock must not disable rate
                // limiting for every later request. Recover the data; the
                // bucket table remains structurally valid.
                tracing::error!("rate limiter state lock was poisoned; recovering");
                poisoned.into_inner()
            }
        };

        let capacity_reached = state.buckets.len() >= MAX_TRACKED_KEYS;
        let prune_due = now.saturating_duration_since(state.last_prune) >= self.window;
        if capacity_reached || prune_due {
            let window = self.window;
            state
                .buckets
                .retain(|_, bucket| now.saturating_duration_since(bucket.start) < window);
            state.last_prune = now;
        }

        if !state.buckets.contains_key(&key) && state.buckets.len() >= MAX_TRACKED_KEYS {
            return Err(RateRejection {
                limit: self.max_requests,
                reset_after_secs: ceil_secs(self.window),
            });
        }

        let window = self.window;
        let bucket = state.buckets.entry(key).or_insert(Bucket {
            start: now,
            count: 0,
        });
        if now.saturating_duration_since(bucket.start) >= window {
            bucket.start = now;
            bucket.count = 0;
        }
        let reset_after = window.saturating_sub(now.saturating_duration_since(bucket.start));

        if bucket.count >= self.max_requests {
            return Err(RateRejection {
                limit: self.max_requests,
                reset_after_secs: ceil_secs(reset_after),
            });
        }

        bucket.count += 1;
        Ok(RateHeaders {
            limit: self.max_requests,
            remaining: self.max_requests - bucket.count,
            reset_after_secs: ceil_secs(reset_after),
        })
    }
}

fn ceil_secs(duration: Duration) -> u64 {
    let secs = duration.as_secs();
    if duration.subsec_nanos() > 0 {
        secs.saturating_add(1)
    } else {
        secs
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn ip(last: u8) -> Option<IpAddr> {
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, last)))
    }

    #[test]
    fn allows_up_to_limit_then_rejects_until_window_resets() {
        let limit = RateLimit::new(2, Duration::from_secs(10));
        let start = Instant::now();

        let first = limit.check_at(start, ip(1)).expect("first request");
        assert_eq!(first.remaining, 1);
        let second = limit.check_at(start + Duration::from_secs(1), ip(1));
        assert_eq!(second.expect("second request").remaining, 0);

        let rejected = limit
            .check_at(start + Duration::from_secs(2), ip(1))
            .expect_err("third request in window is rejected");
        assert_eq!(rejected.reset_after_secs, 8);

        let reset = limit
            .check_at(start + Duration::from_secs(11), ip(1))
            .expect("new window starts");
        assert_eq!(reset.remaining, 1);
    }

    #[test]
    fn keys_are_independent() {
        let limit = RateLimit::new(1, Duration::from_secs(60));
        let start = Instant::now();
        assert!(limit.check_at(start, ip(1)).is_ok());
        assert!(limit.check_at(start, ip(2)).is_ok());
        assert!(limit.check_at(start, ip(1)).is_err());
    }

    #[test]
    fn unknown_peer_keys_are_rate_limited_together() {
        let limit = RateLimit::new(1, Duration::from_secs(60));
        let start = Instant::now();
        assert!(limit.check_at(start, None).is_ok());
        assert!(limit.check_at(start, None).is_err());
    }

    #[test]
    fn reset_header_rounds_up_partial_seconds() {
        let limit = RateLimit::new(1, Duration::from_millis(1500));
        let start = Instant::now();
        let headers = limit.check_at(start, ip(1)).expect("first request");
        assert_eq!(headers.reset_after_secs, 2);
        let rejection = limit
            .check_at(start + Duration::from_millis(1100), ip(1))
            .expect_err("second request is rejected");
        assert_eq!(rejection.reset_after_secs, 1);
    }
}
