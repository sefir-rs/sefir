//! Per-account login throttling and lockout to slow credential stuffing.
//!
//! This complements the IP-based rate limiter in `sefir-security`. Account
//! identifiers are hashed before storage, never stored in clear, and the table
//! size is bounded. Use the same flow for known and unknown accounts (call
//! `record_failure` on every failed login) so behavior does not reveal account
//! existence.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;

use crate::crypto::sha256;
use crate::error::AuthError;

const MAX_TRACKED_ACCOUNTS: usize = 100_000;
const KEY_DOMAIN: &[u8] = b"sefir-login-limiter-v1:";

/// Outcome of a pre-login throttle check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginDecision {
    /// The attempt may proceed to password / MFA verification.
    Allowed,
    /// The account is locked or tracking capacity is exhausted. Reject with
    /// `429 Too Many Requests` and a generic message.
    Throttled {
        /// Suggested `Retry-After` value in whole seconds (at least 1).
        retry_after_secs: u64,
    },
}

/// Configuration for [`LoginLimiter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoginLimiterConfig {
    /// Failed attempts within `failure_window` that trigger a lockout.
    pub max_failures: u32,
    /// Window in which failures are counted (default 15 minutes).
    pub failure_window: Duration,
    /// Lockout duration once `max_failures` is reached (default 15 minutes).
    pub lockout: Duration,
}

impl Default for LoginLimiterConfig {
    fn default() -> Self {
        Self {
            max_failures: 5,
            failure_window: Duration::from_secs(15 * 60),
            lockout: Duration::from_secs(15 * 60),
        }
    }
}

impl LoginLimiterConfig {
    pub(crate) fn validate(&self) -> Result<(), crate::AuthError> {
        if self.max_failures == 0 {
            return Err(crate::AuthError::Config(
                "max_failures must be positive".to_owned(),
            ));
        }
        if self.failure_window.is_zero() || self.lockout.is_zero() {
            return Err(crate::AuthError::Config(
                "login limiter durations must be positive".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    failures: u32,
    window_start: Instant,
    locked_until: Option<Instant>,
}

#[derive(Debug)]
struct State {
    accounts: HashMap<[u8; 32], Entry>,
    last_prune: Instant,
}

/// Async abstraction for per-account login throttling/lockout.
///
/// Built-in [`LoginLimiter`] is process-local; with `redis-store`,
/// [`crate::RedisLoginLimiter`] shares lockout state across instances.
#[async_trait]
pub trait LoginThrottle: Send + Sync {
    /// Checks whether an attempt for `account` may proceed.
    async fn check(&self, account: &str) -> Result<LoginDecision, AuthError>;
    /// Records a failed attempt for `account`.
    async fn record_failure(&self, account: &str) -> Result<(), AuthError>;
    /// Clears failures/lockout after a successful login.
    async fn record_success(&self, account: &str) -> Result<(), AuthError>;
}

#[async_trait]
impl LoginThrottle for LoginLimiter {
    async fn check(&self, account: &str) -> Result<LoginDecision, AuthError> {
        Ok(LoginLimiter::check(self, account))
    }

    async fn record_failure(&self, account: &str) -> Result<(), AuthError> {
        LoginLimiter::record_failure(self, account);
        Ok(())
    }

    async fn record_success(&self, account: &str) -> Result<(), AuthError> {
        LoginLimiter::record_success(self, account);
        Ok(())
    }
}

/// In-memory per-account login limiter with lockout.
///
/// Clones share state. Each account is identified by a SHA-256 hash of its
/// normalized identifier, so raw usernames/emails are not retained. Capacity
/// is bounded at 100,000 tracked accounts; when full (after pruning expired
/// entries), unknown accounts are denied (fail closed) until entries expire.
/// This is process-local; multi-instance deployments need a shared limiter or
/// database-backed counters.
#[derive(Debug, Clone)]
pub struct LoginLimiter {
    config: Arc<LoginLimiterConfig>,
    state: Arc<Mutex<State>>,
}

impl LoginLimiter {
    /// Creates a limiter with the given configuration.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`](crate::AuthError::Config) when
    /// `max_failures`, `failure_window`, or `lockout` is zero.
    pub fn new(config: LoginLimiterConfig) -> Result<Self, crate::AuthError> {
        config.validate()?;
        Ok(Self {
            config: Arc::new(config),
            state: Arc::new(Mutex::new(State {
                accounts: HashMap::new(),
                last_prune: Instant::now(),
            })),
        })
    }

    /// Creates a limiter with default settings (5 failures / 15 min → 15 min
    /// lockout).
    #[must_use]
    #[allow(
        clippy::expect_used,
        reason = "infallible: built-in defaults satisfy the constructor invariants"
    )]
    pub fn default_limiter() -> Self {
        Self::new(LoginLimiterConfig::default()).expect("default login limiter settings are valid")
    }

    /// Returns the active configuration.
    #[must_use]
    pub fn config(&self) -> &LoginLimiterConfig {
        &self.config
    }

    /// Checks whether an attempt for `account` may proceed, using the current
    /// time.
    #[must_use]
    pub fn check(&self, account: &str) -> LoginDecision {
        self.check_at(account, Instant::now())
    }

    /// Records a failed attempt for `account` using the current time.
    pub fn record_failure(&self, account: &str) {
        self.record_failure_at(account, Instant::now());
    }

    /// Clears failures and lockout for `account` after a successful login.
    pub fn record_success(&self, account: &str) {
        let key = account_key(account);
        let mut state = self.lock();
        state.accounts.remove(&key);
    }

    /// Returns the number of tracked account entries (for metrics/tests).
    #[must_use]
    pub fn tracked_accounts(&self) -> usize {
        self.lock().accounts.len()
    }

    fn check_at(&self, account: &str, now: Instant) -> LoginDecision {
        let key = account_key(account);
        let mut state = self.lock();
        self.prune_if_needed(&mut state, now);

        let Some(entry) = state.accounts.get(&key).copied() else {
            if state.accounts.len() >= MAX_TRACKED_ACCOUNTS {
                return LoginDecision::Throttled {
                    retry_after_secs: ceil_secs(self.config.failure_window),
                };
            }
            return LoginDecision::Allowed;
        };

        if let Some(locked_until) = entry.locked_until {
            if now < locked_until {
                return LoginDecision::Throttled {
                    retry_after_secs: ceil_secs(locked_until.saturating_duration_since(now)),
                };
            }
            state.accounts.remove(&key);
            return LoginDecision::Allowed;
        }
        if now.saturating_duration_since(entry.window_start) >= self.config.failure_window {
            state.accounts.remove(&key);
            return LoginDecision::Allowed;
        }
        LoginDecision::Allowed
    }

    fn record_failure_at(&self, account: &str, now: Instant) {
        let key = account_key(account);
        let config = self.config.clone();
        let mut state = self.lock();
        self.prune_if_needed(&mut state, now);
        if !state.accounts.contains_key(&key) && state.accounts.len() >= MAX_TRACKED_ACCOUNTS {
            // Table is full; pre-check denies unknown accounts until the table
            // can be pruned. Do not evict active entries (that would let an
            // attacker reset someone else's lockout).
            return;
        }
        let entry = state.accounts.entry(key).or_insert(Entry {
            failures: 0,
            window_start: now,
            locked_until: None,
        });
        if let Some(locked_until) = entry.locked_until {
            if now < locked_until {
                return;
            }
            *entry = Entry {
                failures: 0,
                window_start: now,
                locked_until: None,
            };
        }
        if now.saturating_duration_since(entry.window_start) >= config.failure_window {
            entry.failures = 0;
            entry.window_start = now;
        }
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= config.max_failures {
            entry.locked_until = Some(
                now.checked_add(config.lockout)
                    .unwrap_or_else(|| now + Duration::from_secs(365 * 24 * 60 * 60)),
            );
            entry.window_start = now;
        }
    }

    fn prune_if_needed(&self, state: &mut State, now: Instant) {
        let capacity = state.accounts.len() >= MAX_TRACKED_ACCOUNTS;
        let prune_due =
            now.saturating_duration_since(state.last_prune) >= self.config.failure_window;
        if capacity || prune_due {
            let window = self.config.failure_window;
            state.accounts.retain(|_, entry| match entry.locked_until {
                Some(locked_until) => locked_until > now,
                None => now.saturating_duration_since(entry.window_start) < window,
            });
            state.last_prune = now;
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn account_key(account: &str) -> [u8; 32] {
    let normalized = account.trim().to_lowercase();
    let mut input = Vec::with_capacity(KEY_DOMAIN.len() + normalized.len());
    input.extend_from_slice(KEY_DOMAIN);
    input.extend_from_slice(normalized.as_bytes());
    sha256(&input)
}

fn ceil_secs(duration: Duration) -> u64 {
    let secs = duration.as_secs();
    if duration.subsec_nanos() > 0 {
        secs.saturating_add(1)
    } else {
        secs.max(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_limiter(max_failures: u32, window_secs: u64, lockout_secs: u64) -> LoginLimiter {
        LoginLimiter::new(LoginLimiterConfig {
            max_failures,
            failure_window: Duration::from_secs(window_secs),
            lockout: Duration::from_secs(lockout_secs),
        })
        .expect("valid config")
    }

    #[test]
    fn locks_after_max_failures_and_unlocks_after_lockout() {
        let limiter = make_limiter(3, 60, 120);
        let start = Instant::now();
        let account = "Alice@Example.com";

        for _ in 0..3 {
            assert_eq!(limiter.check_at(account, start), LoginDecision::Allowed);
            limiter.record_failure_at(account, start);
        }
        assert_eq!(
            limiter.check_at(account, start + Duration::from_secs(10)),
            LoginDecision::Throttled {
                retry_after_secs: 110
            }
        );

        // Once the lockout ends, the entry is cleared and the account is allowed.
        assert_eq!(
            limiter.check_at(account, start + Duration::from_secs(121)),
            LoginDecision::Allowed
        );
        assert_eq!(limiter.tracked_accounts(), 0);
    }

    #[test]
    fn accounts_are_isolated_and_normalized() {
        let limiter = make_limiter(2, 60, 60);
        let start = Instant::now();
        limiter.record_failure_at("alice", start);
        limiter.record_failure_at("alice", start);
        assert!(matches!(
            limiter.check_at("alice", start),
            LoginDecision::Throttled { .. }
        ));
        // Case/whitespace variants are the same account.
        assert!(matches!(
            limiter.check_at("  ALICE ", start),
            LoginDecision::Throttled { .. }
        ));
        // Another account is unaffected.
        assert_eq!(limiter.check_at("bob", start), LoginDecision::Allowed);
        // Raw account names are not used as keys in the table.
        assert_eq!(limiter.tracked_accounts(), 1);
    }

    #[test]
    fn failure_window_resets_counts_and_success_clears_lockout_state() {
        let limiter = make_limiter(2, 60, 60);
        let start = Instant::now();
        limiter.record_failure_at("alice", start);
        // Second failure after the window starts a new window.
        limiter.record_failure_at("alice", start + Duration::from_secs(61));
        assert_eq!(
            limiter.check_at("alice", start + Duration::from_secs(62)),
            LoginDecision::Allowed
        );
        limiter.record_failure_at("alice", start + Duration::from_secs(62));
        assert!(matches!(
            limiter.check_at("alice", start + Duration::from_secs(62)),
            LoginDecision::Throttled { .. }
        ));

        let other = make_limiter(2, 60, 60);
        other.record_failure_at("bob", start);
        other.record_failure_at("bob", start);
        other.record_success("bob");
        assert_eq!(other.check_at("bob", start), LoginDecision::Allowed);
        assert_eq!(other.tracked_accounts(), 0);
    }

    #[test]
    fn invalid_configuration_is_rejected() {
        assert!(
            LoginLimiter::new(LoginLimiterConfig {
                max_failures: 0,
                ..LoginLimiterConfig::default()
            })
            .is_err()
        );
        assert!(
            LoginLimiter::new(LoginLimiterConfig {
                failure_window: Duration::ZERO,
                ..LoginLimiterConfig::default()
            })
            .is_err()
        );
        assert!(
            LoginLimiter::new(LoginLimiterConfig {
                lockout: Duration::ZERO,
                ..LoginLimiterConfig::default()
            })
            .is_err()
        );
    }
}
