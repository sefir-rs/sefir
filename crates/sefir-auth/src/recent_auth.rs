//! Per-session recent re-authentication windows for sensitive actions.
//!
//! This tracker does not authenticate anything. Applications must verify the
//! user's password (and second factor, if enrolled) before calling
//! [`RecentAuth::mark`], then check [`RecentAuth::is_fresh`] before allowing
//! sensitive operations such as issuing API keys or revoking sessions.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;

use crate::error::AuthError;

/// Async abstraction for recent re-authentication freshness state.
///
/// Built-in [`RecentAuth`] is process-local; with the `redis-store` feature
/// [`crate::RedisRecentAuth`] shares windows across instances. Applications
/// can use `Arc<dyn RecentAuthStore>` in handlers to swap backends.
#[async_trait]
pub trait RecentAuthStore: Send + Sync {
    /// Marks `session_id` fresh using the current time, returning its expiry.
    async fn mark(&self, session_id: &str) -> Result<u64, AuthError>;
    /// Returns whether `session_id` is currently fresh.
    async fn is_fresh(&self, session_id: &str) -> Result<bool, AuthError>;
    /// Clears freshness for `session_id`.
    async fn revoke(&self, session_id: &str) -> Result<(), AuthError>;
}

#[async_trait]
impl RecentAuthStore for RecentAuth {
    async fn mark(&self, session_id: &str) -> Result<u64, AuthError> {
        RecentAuth::mark(self, session_id)
    }

    async fn is_fresh(&self, session_id: &str) -> Result<bool, AuthError> {
        Ok(RecentAuth::is_fresh(self, session_id))
    }

    async fn revoke(&self, session_id: &str) -> Result<(), AuthError> {
        RecentAuth::revoke(self, session_id);
        Ok(())
    }
}

const MAX_TRACKED_SESSIONS: usize = 100_000;

/// In-memory tracker of recently re-authenticated sessions.
///
/// Entries are keyed by the public session id and expire after the configured
/// TTL. State is process-local; multi-instance deployments need a shared
/// store with the same semantics. Capacity is bounded at 100,000 sessions and
/// marking new sessions fails closed when full after pruning expired entries.
#[derive(Clone)]
pub struct RecentAuth {
    ttl: Arc<Duration>,
    entries: Arc<Mutex<HashMap<String, u64>>>,
}

impl std::fmt::Debug for RecentAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecentAuth")
            .field("ttl", &self.ttl)
            .finish_non_exhaustive()
    }
}

impl RecentAuth {
    /// Creates a tracker with a positive freshness window.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] when `ttl` is zero or larger than
    /// `i64::MAX` seconds.
    pub fn new(ttl: Duration) -> Result<Self, AuthError> {
        if ttl.is_zero() || ttl.as_secs() > i64::MAX as u64 {
            return Err(AuthError::Config(
                "recent re-authentication ttl must be positive and fit in i64 seconds".to_owned(),
            ));
        }
        Ok(Self {
            ttl: Arc::new(ttl),
            entries: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Returns the configured freshness window.
    #[must_use]
    pub fn ttl(&self) -> Duration {
        *self.ttl
    }

    /// Marks `session_id` as freshly re-authenticated using the current time,
    /// returning the expiry timestamp in Unix seconds.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for an empty session id or
    /// [`AuthError::Store`] when capacity is exhausted.
    pub fn mark(&self, session_id: &str) -> Result<u64, AuthError> {
        self.mark_at(session_id, SystemTime::now())
    }

    /// Marks `session_id` as freshly re-authenticated at an explicit time.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for an empty session id or
    /// [`AuthError::Store`] when capacity is exhausted.
    pub fn mark_at(&self, session_id: &str, now: SystemTime) -> Result<u64, AuthError> {
        if session_id.is_empty() || session_id.len() > 256 {
            return Err(AuthError::Config(
                "recent authentication session id must be 1..=256 bytes".to_owned(),
            ));
        }
        let now_secs = unix_secs(now);
        let expires_at = now_secs.saturating_add(self.ttl.as_secs());
        let mut entries = self.lock();
        entries.retain(|_, expiry| *expiry > now_secs);
        if !entries.contains_key(session_id) && entries.len() >= MAX_TRACKED_SESSIONS {
            return Err(AuthError::Store(
                "recent authentication table is full; retry later".to_owned(),
            ));
        }
        entries.insert(session_id.to_owned(), expires_at);
        Ok(expires_at)
    }

    /// Returns `true` when `session_id` was marked within the TTL.
    #[must_use]
    pub fn is_fresh(&self, session_id: &str) -> bool {
        self.is_fresh_at(session_id, SystemTime::now())
    }

    /// Returns `true` when `session_id` was marked within the TTL at `now`.
    #[must_use]
    pub fn is_fresh_at(&self, session_id: &str, now: SystemTime) -> bool {
        if session_id.is_empty() {
            return false;
        }
        let now_secs = unix_secs(now);
        self.lock()
            .get(session_id)
            .is_some_and(|expires_at| *expires_at > now_secs)
    }

    /// Returns the expiry timestamp for `session_id` when currently fresh.
    #[must_use]
    pub fn expires_at(&self, session_id: &str) -> Option<u64> {
        let now_secs = unix_secs(SystemTime::now());
        self.lock()
            .get(session_id)
            .copied()
            .filter(|expires_at| *expires_at > now_secs)
    }

    /// Clears any freshness window for `session_id` (for example on logout).
    pub fn revoke(&self, session_id: &str) {
        self.lock().remove(session_id);
    }

    /// Number of tracked sessions, including not-yet-pruned expired entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Returns `true` when no session is tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, u64>> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_and_ttl_are_enforced_and_revocation_clears_state() {
        let tracker = RecentAuth::new(Duration::from_secs(60)).expect("tracker");
        let start = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        assert!(!tracker.is_fresh_at("session-1", start));
        assert_eq!(
            tracker.mark_at("session-1", start).expect("mark"),
            1_700_000_060
        );
        assert!(tracker.is_fresh_at("session-1", start));
        assert!(tracker.is_fresh_at("session-1", start + Duration::from_secs(59)));
        assert!(!tracker.is_fresh_at("session-1", start + Duration::from_secs(60)));
        assert!(!tracker.is_fresh_at("session-2", start));

        // Re-marking extends the window from the new time.
        let later = start + Duration::from_secs(50);
        assert_eq!(
            tracker.mark_at("session-1", later).expect("mark"),
            1_700_000_110
        );
        assert!(tracker.is_fresh_at("session-1", start + Duration::from_secs(100)));

        tracker.revoke("session-1");
        assert!(!tracker.is_fresh_at("session-1", later));
        assert_eq!(tracker.len(), 0);
    }

    #[test]
    fn expired_entries_are_pruned_and_invalid_inputs_are_rejected() {
        let tracker = RecentAuth::new(Duration::from_secs(10)).expect("tracker");
        let start = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        tracker.mark_at("old", start).expect("mark");
        tracker
            .mark_at("new", start + Duration::from_secs(20))
            .expect("mark");
        assert_eq!(tracker.len(), 1, "marking prunes expired entries");
        tracker
            .mark_at("latest", start + Duration::from_secs(20))
            .expect("mark");
        assert_eq!(tracker.len(), 2);
        assert!(!tracker.is_fresh_at("old", start + Duration::from_secs(20)));

        assert!(matches!(
            RecentAuth::new(Duration::ZERO),
            Err(AuthError::Config(_))
        ));
        assert!(matches!(
            tracker.mark_at("", start),
            Err(AuthError::Config(_))
        ));
        assert!(!tracker.is_fresh(""));
        assert!(!format!("{tracker:?}").contains("session"));
    }
}
