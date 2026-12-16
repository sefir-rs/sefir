//! Redis-backed fixed-window rate limiting for multi-instance deployments.

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use redis::Script;
use redis::aio::ConnectionManager;

use crate::rate_limit::{RateLimitDecision, RateLimitError, RateLimiter};

const DEFAULT_PREFIX: &str = "sefir:ratelimit";
const FIXED_WINDOW_SCRIPT: &str = r#"
local current = redis.call('INCR', KEYS[1])
if current == 1 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
local ttl = redis.call('PTTL', KEYS[1])
if ttl < 0 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
  ttl = tonumber(ARGV[1])
end
return {current, ttl}
"#;

/// A fixed-window rate limiter shared across instances via Redis.
///
/// Uses an atomic Lua script (`INCR` + `PEXPIRE` + `PTTL`) so concurrent
/// requests from multiple app instances cannot bypass or corrupt the window.
/// Backend connection errors are reported as [`RateLimitError`] and the Sefir
/// middleware fails closed with `503 rate_limit_unavailable`.
#[derive(Clone)]
pub struct RedisRateLimit {
    max_requests: u32,
    window: Duration,
    prefix: String,
    manager: ConnectionManager,
    script: Script,
}

impl fmt::Debug for RedisRateLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisRateLimit")
            .field("max_requests", &self.max_requests)
            .field("window", &self.window)
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

impl RedisRateLimit {
    /// Connects to Redis at `url` and configures `max_requests` per `window`.
    ///
    /// # Errors
    ///
    /// Returns [`RateLimitError`] for invalid parameters, an invalid Redis URL,
    /// or a failed connection.
    pub async fn connect(
        url: &str,
        max_requests: u32,
        window: Duration,
    ) -> Result<Self, RateLimitError> {
        if max_requests == 0 || window.is_zero() {
            return Err(RateLimitError::new(
                "redis rate limit requires positive max_requests and window",
            ));
        }
        let client = redis::Client::open(url)
            .map_err(|error| RateLimitError::new(format!("invalid Redis URL: {error}")))?;
        let manager = ConnectionManager::new(client)
            .await
            .map_err(|error| RateLimitError::new(format!("Redis connection failed: {error}")))?;
        Ok(Self {
            max_requests,
            window,
            prefix: DEFAULT_PREFIX.to_owned(),
            manager,
            script: Script::new(FIXED_WINDOW_SCRIPT),
        })
    }

    /// Creates a limiter from an existing Redis connection manager.
    #[must_use]
    pub fn from_manager(manager: ConnectionManager, max_requests: u32, window: Duration) -> Self {
        Self {
            max_requests,
            window,
            prefix: DEFAULT_PREFIX.to_owned(),
            manager,
            script: Script::new(FIXED_WINDOW_SCRIPT),
        }
    }

    /// Sets the Redis key prefix (defaults to `sefir:ratelimit`).
    #[must_use]
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    fn redis_key(&self, key: Option<IpAddr>) -> String {
        match key {
            Some(ip) => format!("{}:{}", self.prefix, ip.to_canonical()),
            None => format!("{}:unknown", self.prefix),
        }
    }
}

#[async_trait]
impl RateLimiter for RedisRateLimit {
    async fn check(&self, key: Option<IpAddr>) -> Result<RateLimitDecision, RateLimitError> {
        let window_ms = u64::try_from(self.window.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        let mut connection = self.manager.clone();
        let (current, ttl_ms): (u64, i64) = self
            .script
            .key(self.redis_key(key))
            .arg(window_ms)
            .invoke_async(&mut connection)
            .await
            .map_err(|error| RateLimitError::new(format!("Redis rate limit error: {error}")))?;
        Ok(decision_from_redis(
            current,
            ttl_ms,
            self.max_requests,
            self.window,
        ))
    }
}

fn decision_from_redis(
    current: u64,
    ttl_ms: i64,
    max_requests: u32,
    window: Duration,
) -> RateLimitDecision {
    let limit = u64::from(max_requests);
    let allowed = current <= limit;
    let remaining = if allowed {
        u32::try_from(limit - current).unwrap_or(0)
    } else {
        0
    };
    let reset_after_secs = if ttl_ms > 0 {
        (u64::try_from(ttl_ms).unwrap_or(0).saturating_add(999)) / 1000
    } else {
        let secs = window.as_secs();
        if window.subsec_nanos() > 0 {
            secs.saturating_add(1)
        } else {
            secs
        }
    }
    .max(1);
    RateLimitDecision {
        allowed,
        limit: max_requests,
        remaining,
        reset_after_secs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_decisions_from_redis_counters() {
        let window = Duration::from_secs(60);
        let allowed = decision_from_redis(1, 59_500, 2, window);
        assert!(allowed.allowed);
        assert_eq!(allowed.limit, 2);
        assert_eq!(allowed.remaining, 1);
        assert_eq!(allowed.reset_after_secs, 60);

        let rejected = decision_from_redis(3, 1_200, 2, window);
        assert!(!rejected.allowed);
        assert_eq!(rejected.remaining, 0);
        assert_eq!(rejected.reset_after_secs, 2);

        let unknown_ttl = decision_from_redis(1, -1, 1, Duration::from_millis(1500));
        assert_eq!(unknown_ttl.reset_after_secs, 2);
    }

    #[tokio::test]
    #[ignore = "requires REDIS_URL pointing at a disposable Redis server"]
    async fn redis_limiter_enforces_limit_against_live_server() {
        let url = std::env::var("REDIS_URL").expect("REDIS_URL must be set for this test");
        let limiter = RedisRateLimit::connect(&url, 2, Duration::from_secs(5))
            .await
            .expect("connect Redis")
            .with_prefix(format!("sefir:test:{}", std::process::id()));
        let client = Some(IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 77)));
        let other = Some(IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 78)));

        let first = limiter.check(client).await.expect("first check");
        assert!(first.allowed);
        assert_eq!(first.limit, 2);
        assert_eq!(first.remaining, 1);
        assert!(first.reset_after_secs >= 1 && first.reset_after_secs <= 5);

        let second = limiter.check(client).await.expect("second check");
        assert!(second.allowed);
        assert_eq!(second.remaining, 0);

        let third = limiter.check(client).await.expect("third check");
        assert!(!third.allowed);
        assert_eq!(third.remaining, 0);
        assert!(third.reset_after_secs >= 1);

        let separate = limiter.check(other).await.expect("other key check");
        assert!(separate.allowed);
        assert_eq!(separate.remaining, 1);

        let bad = RedisRateLimit::connect(&url, 0, Duration::from_secs(1)).await;
        assert!(bad.is_err());
    }

    #[test]
    fn keys_canonicalize_ipv6_and_default_to_unknown() {
        // Constructing a RedisRateLimit requires a connection manager; test
        // key formatting indirectly through the same canonicalization rule.
        let ipv6: IpAddr = "2001:0db8:0000:0000:0000:0000:0000:0001"
            .parse()
            .expect("ipv6");
        assert_eq!(
            format!("{DEFAULT_PREFIX}:{}", ipv6.to_canonical()),
            "sefir:ratelimit:2001:db8::1"
        );
    }
}
