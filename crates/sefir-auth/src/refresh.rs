//! Rotating refresh tokens with reuse detection.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::crypto::{random_hex, random_token, sha256_token};
use crate::error::AuthError;
use crate::session::{IssuedSession, SessionManager};

const DEFAULT_REFRESH_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// A stored refresh-token record. Keys and replacement pointers are hashes;
/// the raw refresh token is never stored.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshTokenRecord {
    /// SHA-256 hash of the raw token, base64url encoded.
    pub token_hash: String,
    /// Identifier shared by every rotation descendant and ancestor.
    pub family_id: String,
    /// Subject the token was issued for.
    pub subject: String,
    /// Roles captured when the family was created.
    pub roles: Vec<String>,
    /// Scopes captured when the family was created.
    pub scopes: Vec<String>,
    /// Creation time as Unix seconds.
    pub created_at: u64,
    /// Expiry time as Unix seconds.
    pub expires_at: u64,
    /// Time the token was successfully rotated, if any.
    pub consumed_at: Option<u64>,
    /// Hash of the replacement token, when rotated.
    pub replaced_by: Option<String>,
    /// Revocation time, set when the whole family is revoked.
    pub revoked_at: Option<u64>,
    /// Public id of the session created alongside this token, when the family
    /// is linked to sessions. On refresh-token reuse, every linked session in
    /// the family is revoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

impl fmt::Debug for RefreshTokenRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefreshTokenRecord")
            .field("token_hash", &"[REDACTED]")
            .field("family_id", &self.family_id)
            .field("subject", &self.subject)
            .field("roles", &self.roles)
            .field("scopes", &self.scopes)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("consumed_at", &self.consumed_at)
            .field("replaced_by", &"[REDACTED]")
            .field("revoked_at", &self.revoked_at)
            .field("session_id", &self.session_id)
            .finish()
    }
}

/// A newly issued or rotated refresh token. The raw token is returned once.
#[derive(Clone, PartialEq, Eq)]
pub struct IssuedRefreshToken {
    /// Raw token to give to the client over a secure channel.
    pub token: String,
    /// Stored record (contains only hashes).
    pub record: RefreshTokenRecord,
}

impl fmt::Debug for IssuedRefreshToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedRefreshToken")
            .field("token", &"[REDACTED]")
            .field("record", &self.record)
            .finish()
    }
}

/// Result of presenting a refresh token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshRotation {
    /// The token was valid, consumed, and replaced by a fresh token in the same
    /// family. Boxed to keep the enum small on error paths.
    Rotated(Box<IssuedRefreshToken>),
    /// A previously consumed token was presented again. The whole family has
    /// been revoked; the caller must require re-authentication and should emit
    /// a high-priority security audit event.
    ReuseDetected,
    /// The token is unknown, expired, or individually revoked.
    Invalid,
}

/// Result of rotating a refresh token when sessions are linked to the family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkedRefreshRotation {
    /// The token was rotated and a fresh session was created for the new
    /// token; the previous linked session was revoked.
    Rotated(Box<IssuedSessionTokens>),
    /// A previously consumed token was presented again. The whole family and
    /// every linked session in it have been revoked.
    ReuseDetected,
    /// The token is unknown, expired, or individually revoked.
    Invalid,
}

/// A refresh token paired with the session created alongside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedSessionTokens {
    /// Newly created session.
    pub session: IssuedSession,
    /// Newly issued refresh token linked to `session.record.id`.
    pub refresh: IssuedRefreshToken,
}

/// Backing store for rotating refresh tokens.
///
/// `consume` must be atomic (compare-and-set): it returns `true` only for the
/// single caller that transitions a non-consumed, non-revoked record to
/// consumed. Database-backed stores should implement this in a transaction or
/// conditional `UPDATE`.
#[async_trait]
pub trait RefreshTokenStore: Send + Sync {
    /// Inserts a new record.
    async fn insert(&self, record: RefreshTokenRecord) -> Result<(), AuthError>;
    /// Fetches a record by token hash.
    async fn get(&self, token_hash: &str) -> Result<Option<RefreshTokenRecord>, AuthError>;
    /// Atomically marks `token_hash` consumed and records its replacement.
    /// Returns `false` if the record is missing, already consumed, or revoked.
    async fn consume(
        &self,
        token_hash: &str,
        consumed_at: u64,
        replaced_by: &str,
    ) -> Result<bool, AuthError>;
    /// Revokes every not-yet-revoked record in `family_id`, returning how many
    /// records changed.
    async fn revoke_family(&self, family_id: &str, revoked_at: u64) -> Result<usize, AuthError>;
    /// Revokes one record; returns whether it changed.
    async fn revoke(&self, token_hash: &str, revoked_at: u64) -> Result<bool, AuthError>;
    /// Returns the distinct session ids linked to records in `family_id`.
    async fn family_session_ids(&self, family_id: &str) -> Result<Vec<String>, AuthError>;
    /// Returns a snapshot of stored records (contains only hashes, never raw
    /// tokens).
    async fn list(&self) -> Result<Vec<RefreshTokenRecord>, AuthError>;
}

/// In-memory refresh-token store for tests and single-process services.
#[derive(Debug, Default)]
pub struct MemoryRefreshTokenStore {
    records: RwLock<HashMap<String, RefreshTokenRecord>>,
}

impl MemoryRefreshTokenStore {
    /// Creates an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl RefreshTokenStore for MemoryRefreshTokenStore {
    async fn insert(&self, record: RefreshTokenRecord) -> Result<(), AuthError> {
        self.records
            .write()
            .await
            .insert(record.token_hash.clone(), record);
        Ok(())
    }

    async fn get(&self, token_hash: &str) -> Result<Option<RefreshTokenRecord>, AuthError> {
        Ok(self.records.read().await.get(token_hash).cloned())
    }

    async fn consume(
        &self,
        token_hash: &str,
        consumed_at: u64,
        replaced_by: &str,
    ) -> Result<bool, AuthError> {
        let mut records = self.records.write().await;
        let Some(record) = records.get_mut(token_hash) else {
            return Ok(false);
        };
        if record.consumed_at.is_some() || record.revoked_at.is_some() {
            return Ok(false);
        }
        record.consumed_at = Some(consumed_at);
        record.replaced_by = Some(replaced_by.to_owned());
        Ok(true)
    }

    async fn revoke_family(&self, family_id: &str, revoked_at: u64) -> Result<usize, AuthError> {
        let mut changed = 0;
        for record in self.records.write().await.values_mut() {
            if record.family_id == family_id && record.revoked_at.is_none() {
                record.revoked_at = Some(revoked_at);
                changed += 1;
            }
        }
        Ok(changed)
    }

    async fn revoke(&self, token_hash: &str, revoked_at: u64) -> Result<bool, AuthError> {
        let mut records = self.records.write().await;
        let Some(record) = records.get_mut(token_hash) else {
            return Ok(false);
        };
        if record.revoked_at.is_some() {
            return Ok(false);
        }
        record.revoked_at = Some(revoked_at);
        Ok(true)
    }

    async fn family_session_ids(&self, family_id: &str) -> Result<Vec<String>, AuthError> {
        let mut ids: Vec<String> = self
            .records
            .read()
            .await
            .values()
            .filter(|record| record.family_id == family_id)
            .filter_map(|record| record.session_id.clone())
            .collect();
        ids.sort();
        ids.dedup();
        Ok(ids)
    }

    async fn list(&self) -> Result<Vec<RefreshTokenRecord>, AuthError> {
        Ok(self.records.read().await.values().cloned().collect())
    }
}

/// Configuration for refresh tokens.
#[derive(Debug, Clone)]
pub struct RefreshConfig {
    /// Lifetime of each rotated token, measured from its own issue time.
    /// Defaults to 30 days.
    pub ttl: Duration,
}

impl Default for RefreshConfig {
    fn default() -> Self {
        Self {
            ttl: DEFAULT_REFRESH_TTL,
        }
    }
}

/// Issues and rotates refresh tokens with automatic family revocation on reuse.
///
/// Rotation model:
///
/// 1. Login calls [`RefreshTokenManager::issue`], starting a new family.
/// 2. The client exchanges the current token with [`RefreshTokenManager::rotate`].
///    The old token is atomically marked consumed and a new token in the same
///    family is returned.
/// 3. If a consumed token is presented again, the server assumes it was stolen
///    (or replayed) and revokes every token in the family, returning
///    [`RefreshRotation::ReuseDetected`]. Both the attacker and the legitimate
///    holder must re-authenticate.
///
/// Concurrent rotations of the same token are resolved atomically by
/// [`RefreshTokenStore::consume`]; the losing request detects reuse and revokes
/// the family, which is fail-closed.
#[derive(Clone)]
pub struct RefreshTokenManager {
    store: Arc<dyn RefreshTokenStore>,
    config: Arc<RefreshConfig>,
    sessions: Option<SessionManager>,
}

impl fmt::Debug for RefreshTokenManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefreshTokenManager")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl RefreshTokenManager {
    /// Creates a manager from a store and configuration.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] if `ttl` is zero or too large.
    pub fn new(
        store: Arc<dyn RefreshTokenStore>,
        config: RefreshConfig,
    ) -> Result<Self, AuthError> {
        if config.ttl.is_zero() {
            return Err(AuthError::Config(
                "refresh token ttl must be positive".to_owned(),
            ));
        }
        if config.ttl.as_secs() > i64::MAX as u64 {
            return Err(AuthError::Config(
                "refresh token ttl is too large".to_owned(),
            ));
        }
        Ok(Self {
            store,
            config: Arc::new(config),
            sessions: None,
        })
    }

    /// Links this manager to a session manager.
    ///
    /// With sessions configured, [`RefreshTokenManager::issue_with_session`]
    /// and [`RefreshTokenManager::rotate_with_session`] create sessions bound
    /// to refresh records, and refresh-token reuse revokes every session
    /// linked to the affected family (including on plain
    /// [`RefreshTokenManager::rotate`]).
    #[must_use]
    pub fn with_sessions(mut self, sessions: SessionManager) -> Self {
        self.sessions = Some(sessions);
        self
    }

    fn require_sessions(&self) -> Result<&SessionManager, AuthError> {
        self.sessions.as_ref().ok_or_else(|| {
            AuthError::Config(
                "RefreshTokenManager has no SessionManager; call with_sessions first".to_owned(),
            )
        })
    }

    async fn revoke_linked_sessions(&self, family_id: &str) -> Result<usize, AuthError> {
        let Some(sessions) = &self.sessions else {
            return Ok(0);
        };
        let ids = self.store.family_session_ids(family_id).await?;
        let mut revoked = 0;
        for id in ids {
            if sessions.revoke_by_id(&id).await? {
                revoked += 1;
            }
        }
        Ok(revoked)
    }

    async fn revoke_family_and_sessions(
        &self,
        family_id: &str,
        now_secs: u64,
    ) -> Result<(), AuthError> {
        self.store.revoke_family(family_id, now_secs).await?;
        self.revoke_linked_sessions(family_id).await?;
        Ok(())
    }

    /// Creates a manager backed by a new [`MemoryRefreshTokenStore`].
    ///
    /// # Errors
    ///
    /// Returns an error under the same conditions as
    /// [`RefreshTokenManager::new`].
    pub fn in_memory(config: RefreshConfig) -> Result<Self, AuthError> {
        Self::new(Arc::new(MemoryRefreshTokenStore::new()), config)
    }

    /// Returns the active configuration.
    #[must_use]
    pub fn config(&self) -> &RefreshConfig {
        &self.config
    }

    /// Starts a new token family using the current time.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Rng`] or [`AuthError::Store`] on generation or
    /// storage failure.
    pub async fn issue(
        &self,
        subject: impl Into<String>,
        roles: Vec<String>,
        scopes: Vec<String>,
    ) -> Result<IssuedRefreshToken, AuthError> {
        self.issue_at(SystemTime::now(), subject, roles, scopes)
            .await
    }

    /// Starts a new token family at an explicit time.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Rng`] or [`AuthError::Store`] on generation or
    /// storage failure.
    pub async fn issue_at(
        &self,
        now: SystemTime,
        subject: impl Into<String>,
        roles: Vec<String>,
        scopes: Vec<String>,
    ) -> Result<IssuedRefreshToken, AuthError> {
        let raw = random_token(32)?;
        let now_secs = unix_secs(now);
        let record = RefreshTokenRecord {
            token_hash: sha256_token(raw.as_bytes()),
            family_id: random_hex(16)?,
            subject: subject.into(),
            roles,
            scopes,
            created_at: now_secs,
            expires_at: now_secs.saturating_add(self.config.ttl.as_secs()),
            consumed_at: None,
            replaced_by: None,
            revoked_at: None,
            session_id: None,
        };
        self.store.insert(record.clone()).await?;
        Ok(IssuedRefreshToken { token: raw, record })
    }

    /// Starts a new token family and a linked session using the current time.
    ///
    /// Requires [`RefreshTokenManager::with_sessions`]. If the refresh record
    /// cannot be stored, the new session is revoked on a best-effort basis.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] when no session manager is configured,
    /// or [`AuthError::Rng`]/[`AuthError::Store`] on generation or storage
    /// failure.
    pub async fn issue_with_session(
        &self,
        subject: impl Into<String>,
        roles: Vec<String>,
        scopes: Vec<String>,
    ) -> Result<IssuedSessionTokens, AuthError> {
        self.issue_with_session_at(SystemTime::now(), subject, roles, scopes)
            .await
    }

    /// Starts a new token family and a linked session at an explicit time.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] when no session manager is configured,
    /// or [`AuthError::Rng`]/[`AuthError::Store`] on generation or storage
    /// failure.
    pub async fn issue_with_session_at(
        &self,
        now: SystemTime,
        subject: impl Into<String>,
        roles: Vec<String>,
        scopes: Vec<String>,
    ) -> Result<IssuedSessionTokens, AuthError> {
        let sessions = self.require_sessions()?;
        let subject = subject.into();
        let session = sessions
            .create_at(now, subject.clone(), roles.clone(), scopes.clone())
            .await?;
        let raw = random_token(32)?;
        let now_secs = unix_secs(now);
        let record = RefreshTokenRecord {
            token_hash: sha256_token(raw.as_bytes()),
            family_id: random_hex(16)?,
            subject,
            roles,
            scopes,
            created_at: now_secs,
            expires_at: now_secs.saturating_add(self.config.ttl.as_secs()),
            consumed_at: None,
            replaced_by: None,
            revoked_at: None,
            session_id: Some(session.record.id.clone()),
        };
        if let Err(error) = self.store.insert(record.clone()).await {
            let _ = sessions.revoke(&session.session_token).await;
            return Err(error);
        }
        Ok(IssuedSessionTokens {
            session,
            refresh: IssuedRefreshToken { token: raw, record },
        })
    }

    /// Rotates a refresh token using the current time.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] or [`AuthError::Rng`] on backend failure.
    pub async fn rotate(&self, raw_token: &str) -> Result<RefreshRotation, AuthError> {
        self.rotate_at(raw_token, SystemTime::now()).await
    }

    /// Rotates a refresh token at an explicit time.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] or [`AuthError::Rng`] on backend failure.
    /// Invalid, expired, reused, and revoked tokens are reported through
    /// [`RefreshRotation`], not as errors.
    pub async fn rotate_at(
        &self,
        raw_token: &str,
        now: SystemTime,
    ) -> Result<RefreshRotation, AuthError> {
        if raw_token.is_empty() || raw_token.len() > 512 {
            return Ok(RefreshRotation::Invalid);
        }
        let old_hash = sha256_token(raw_token.as_bytes());
        let Some(old) = self.store.get(&old_hash).await? else {
            return Ok(RefreshRotation::Invalid);
        };
        let now_secs = unix_secs(now);

        if old.revoked_at.is_some() || now_secs >= old.expires_at {
            return Ok(RefreshRotation::Invalid);
        }
        if old.consumed_at.is_some() {
            self.revoke_family_and_sessions(&old.family_id, now_secs)
                .await?;
            return Ok(RefreshRotation::ReuseDetected);
        }

        let new_raw = random_token(32)?;
        let new_record = RefreshTokenRecord {
            token_hash: sha256_token(new_raw.as_bytes()),
            family_id: old.family_id.clone(),
            subject: old.subject.clone(),
            roles: old.roles.clone(),
            scopes: old.scopes.clone(),
            created_at: now_secs,
            expires_at: now_secs.saturating_add(self.config.ttl.as_secs()),
            consumed_at: None,
            replaced_by: None,
            revoked_at: None,
            session_id: None,
        };
        self.store.insert(new_record.clone()).await?;

        match self
            .store
            .consume(&old_hash, now_secs, &new_record.token_hash)
            .await
        {
            Ok(true) => Ok(RefreshRotation::Rotated(Box::new(IssuedRefreshToken {
                token: new_raw,
                record: new_record,
            }))),
            Ok(false) => {
                // Lost a race with another rotation or a concurrent revocation.
                // Fail closed: revoke the whole family, including the token we
                // just inserted, and any linked sessions.
                self.revoke_family_and_sessions(&old.family_id, now_secs)
                    .await?;
                Ok(RefreshRotation::ReuseDetected)
            }
            Err(error) => {
                let _ = self
                    .revoke_family_and_sessions(&old.family_id, now_secs)
                    .await;
                Err(error)
            }
        }
    }

    /// Rotates a refresh token using the current time and creates a fresh
    /// linked session, revoking the previous linked session.
    ///
    /// Requires [`RefreshTokenManager::with_sessions`]. On reuse, the token
    /// family and every linked session in the family are revoked.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] when no session manager is configured,
    /// or [`AuthError::Store`]/[`AuthError::Rng`] on backend failure.
    pub async fn rotate_with_session(
        &self,
        raw_token: &str,
    ) -> Result<LinkedRefreshRotation, AuthError> {
        self.rotate_with_session_at(raw_token, SystemTime::now())
            .await
    }

    /// Rotates a refresh token at an explicit time and creates a fresh linked
    /// session.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] when no session manager is configured,
    /// or [`AuthError::Store`]/[`AuthError::Rng`] on backend failure.
    pub async fn rotate_with_session_at(
        &self,
        raw_token: &str,
        now: SystemTime,
    ) -> Result<LinkedRefreshRotation, AuthError> {
        let sessions = self.require_sessions()?;
        if raw_token.is_empty() || raw_token.len() > 512 {
            return Ok(LinkedRefreshRotation::Invalid);
        }
        let old_hash = sha256_token(raw_token.as_bytes());
        let Some(old) = self.store.get(&old_hash).await? else {
            return Ok(LinkedRefreshRotation::Invalid);
        };
        let now_secs = unix_secs(now);

        if old.revoked_at.is_some() || now_secs >= old.expires_at {
            return Ok(LinkedRefreshRotation::Invalid);
        }
        if old.consumed_at.is_some() {
            self.revoke_family_and_sessions(&old.family_id, now_secs)
                .await?;
            return Ok(LinkedRefreshRotation::ReuseDetected);
        }

        let new_session = sessions
            .create_at(
                now,
                old.subject.clone(),
                old.roles.clone(),
                old.scopes.clone(),
            )
            .await?;
        let new_raw = random_token(32)?;
        let new_record = RefreshTokenRecord {
            token_hash: sha256_token(new_raw.as_bytes()),
            family_id: old.family_id.clone(),
            subject: old.subject.clone(),
            roles: old.roles.clone(),
            scopes: old.scopes.clone(),
            created_at: now_secs,
            expires_at: now_secs.saturating_add(self.config.ttl.as_secs()),
            consumed_at: None,
            replaced_by: None,
            revoked_at: None,
            session_id: Some(new_session.record.id.clone()),
        };
        if let Err(error) = self.store.insert(new_record.clone()).await {
            let _ = sessions.revoke_by_id(&new_session.record.id).await;
            return Err(error);
        }

        match self
            .store
            .consume(&old_hash, now_secs, &new_record.token_hash)
            .await
        {
            Ok(true) => {
                // The previous session linked to this family is replaced by
                // the new session. If cleanup fails, fail closed by revoking
                // the family and all linked sessions.
                if let Some(old_session_id) = old.session_id.as_deref()
                    && let Err(error) = sessions.revoke_by_id(old_session_id).await
                {
                    let _ = self
                        .revoke_family_and_sessions(&old.family_id, now_secs)
                        .await;
                    return Err(error);
                }
                Ok(LinkedRefreshRotation::Rotated(Box::new(
                    IssuedSessionTokens {
                        session: new_session,
                        refresh: IssuedRefreshToken {
                            token: new_raw,
                            record: new_record,
                        },
                    },
                )))
            }
            Ok(false) => {
                self.revoke_family_and_sessions(&old.family_id, now_secs)
                    .await?;
                Ok(LinkedRefreshRotation::ReuseDetected)
            }
            Err(error) => {
                let _ = self
                    .revoke_family_and_sessions(&old.family_id, now_secs)
                    .await;
                Err(error)
            }
        }
    }

    /// Revokes one refresh token (its hash record).
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] if the store fails.
    pub async fn revoke(&self, raw_token: &str) -> Result<bool, AuthError> {
        if raw_token.is_empty() || raw_token.len() > 512 {
            return Ok(false);
        }
        let hash = sha256_token(raw_token.as_bytes());
        self.store.revoke(&hash, unix_secs(SystemTime::now())).await
    }

    /// Revokes every token in a family (for example on logout-all or an
    /// account compromise) and every session linked to that family when a
    /// session manager is configured.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] if the store fails.
    pub async fn revoke_family(&self, family_id: &str) -> Result<usize, AuthError> {
        let now_secs = unix_secs(SystemTime::now());
        let revoked = self.store.revoke_family(family_id, now_secs).await?;
        self.revoke_linked_sessions(family_id).await?;
        Ok(revoked)
    }

    /// Lists stored refresh-token records (contains only hashes, never raw
    /// tokens), for admin views and reconciliation.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] if the store fails.
    pub async fn list(&self) -> Result<Vec<RefreshTokenRecord>, AuthError> {
        self.store.list().await
    }
}

fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
impl RefreshRotation {
    fn into_rotated(self) -> IssuedRefreshToken {
        match self {
            Self::Rotated(token) => *token,
            other => panic!("expected rotation, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> RefreshConfig {
        RefreshConfig {
            ttl: Duration::from_secs(3600),
        }
    }

    async fn manager() -> RefreshTokenManager {
        RefreshTokenManager::in_memory(config()).expect("valid config")
    }

    #[tokio::test]
    async fn issue_and_rotate_chain_preserves_family_and_subject() {
        let manager = manager().await;
        let now = SystemTime::now();
        let first = manager
            .issue_at(
                now,
                "user-1",
                vec!["member".to_owned()],
                vec!["todos:read".to_owned()],
            )
            .await
            .expect("issued");

        assert!(!format!("{first:?}").contains(&first.token));
        assert!(!format!("{:?}", first.record).contains(&first.record.token_hash));

        let rotated = manager
            .rotate_at(&first.token, now + Duration::from_secs(60))
            .await
            .expect("rotate");
        let RefreshRotation::Rotated(second) = rotated else {
            panic!("expected rotation, got {rotated:?}");
        };
        assert_ne!(second.token, first.token);
        assert_eq!(second.record.family_id, first.record.family_id);
        assert_eq!(second.record.subject, "user-1");
        assert_eq!(second.record.roles, vec!["member".to_owned()]);
        assert_eq!(second.record.scopes, vec!["todos:read".to_owned()]);
        let first_created = first.record.created_at;
        assert_eq!(second.record.created_at, first_created + 60);
        assert_eq!(second.record.expires_at, first_created + 3660);

        let mut current = *second;
        for step in 0..3_u64 {
            let next = manager
                .rotate_at(&current.token, now + Duration::from_secs(60 * (step + 2)))
                .await
                .expect("rotate")
                .into_rotated();
            current = next;
        }
        assert_eq!(
            manager
                .rotate_at(&current.token, now + Duration::from_secs(600))
                .await
                .expect("rotate")
                .into_rotated()
                .record
                .family_id,
            first.record.family_id
        );
    }

    #[tokio::test]
    async fn replaying_a_consumed_token_revokes_the_whole_family() {
        let manager = manager().await;
        let first = manager
            .issue("user-1", vec![], vec![])
            .await
            .expect("issued");
        let second = manager
            .rotate(&first.token)
            .await
            .expect("rotate")
            .into_rotated();
        let third = manager
            .rotate(&second.token)
            .await
            .expect("rotate")
            .into_rotated();

        // Replay of the oldest token is detected and all family tokens die.
        assert_eq!(
            manager.rotate(&first.token).await.expect("rotate"),
            RefreshRotation::ReuseDetected
        );
        assert_eq!(
            manager.rotate(&second.token).await.expect("rotate"),
            RefreshRotation::Invalid
        );
        assert_eq!(
            manager.rotate(&third.token).await.expect("rotate"),
            RefreshRotation::Invalid
        );

        // A separate family is unaffected.
        let other_family = manager
            .issue("user-2", vec![], vec![])
            .await
            .expect("issued");
        assert!(matches!(
            manager.rotate(&other_family.token).await.expect("rotate"),
            RefreshRotation::Rotated(_)
        ));
    }

    #[tokio::test]
    async fn expired_revoked_unknown_and_malformed_tokens_are_invalid() {
        let manager = manager().await;
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let token = manager
            .issue_at(now, "user-1", vec![], vec![])
            .await
            .expect("issued");

        assert_eq!(
            manager
                .rotate_at(&token.token, now + Duration::from_secs(3600))
                .await
                .expect("rotate"),
            RefreshRotation::Invalid
        );
        assert_eq!(
            manager.rotate("").await.expect("rotate"),
            RefreshRotation::Invalid
        );
        assert_eq!(
            manager.rotate("not-a-token").await.expect("rotate"),
            RefreshRotation::Invalid
        );

        let revoked = manager
            .issue("user-1", vec![], vec![])
            .await
            .expect("issued");
        assert!(manager.revoke(&revoked.token).await.expect("revoke"));
        assert_eq!(
            manager.rotate(&revoked.token).await.expect("rotate"),
            RefreshRotation::Invalid
        );

        let family = manager
            .issue("user-1", vec![], vec![])
            .await
            .expect("issued");
        let rotated = manager
            .rotate(&family.token)
            .await
            .expect("rotate")
            .into_rotated();
        assert_eq!(
            manager
                .revoke_family(&family.record.family_id)
                .await
                .expect("revoke family"),
            2,
            "consumed ancestor and current token are both revoked"
        );
        assert_eq!(
            manager.rotate(&rotated.token).await.expect("rotate"),
            RefreshRotation::Invalid
        );
    }

    #[tokio::test]
    async fn concurrent_rotation_of_one_token_fails_closed() {
        let manager = manager().await;
        let issued = manager
            .issue("user-1", vec![], vec![])
            .await
            .expect("issued");

        let (left, right) =
            tokio::join!(manager.rotate(&issued.token), manager.rotate(&issued.token));
        let left = left.expect("rotate");
        let right = right.expect("rotate");
        let outcomes = [left, right];

        let rotated_count = outcomes
            .iter()
            .filter(|outcome| matches!(outcome, RefreshRotation::Rotated(_)))
            .count();
        let reuse_count = outcomes
            .iter()
            .filter(|outcome| matches!(outcome, RefreshRotation::ReuseDetected))
            .count();
        assert_eq!(rotated_count, 1, "exactly one rotation can win");
        assert_eq!(reuse_count, 1, "the loser is treated as reuse");

        // The winner's token is revoked by the fail-closed family wipe.
        let winner = outcomes
            .into_iter()
            .find_map(|outcome| match outcome {
                RefreshRotation::Rotated(token) => Some(token),
                _ => None,
            })
            .expect("one rotated token");
        assert_eq!(
            manager.rotate(&winner.token).await.expect("rotate"),
            RefreshRotation::Invalid
        );
    }

    #[tokio::test]
    async fn linked_sessions_rotate_and_are_revoked_on_reuse() {
        let sessions = SessionManager::in_memory(crate::SessionConfig::for_local_development())
            .expect("session config");
        let manager = RefreshTokenManager::in_memory(config())
            .expect("refresh config")
            .with_sessions(sessions.clone());
        let now = SystemTime::now();

        let first = manager
            .issue_with_session_at(
                now,
                "user-1",
                vec!["member".to_owned()],
                vec!["todos:read".to_owned()],
            )
            .await
            .expect("issued");
        assert_eq!(
            first.refresh.record.session_id.as_deref(),
            Some(first.session.record.id.as_str())
        );
        assert!(
            sessions
                .authenticate(&first.session.session_token)
                .await
                .expect("authenticate")
                .is_some()
        );

        let rotated = manager
            .rotate_with_session_at(&first.refresh.token, now + Duration::from_secs(30))
            .await
            .expect("rotate");
        let LinkedRefreshRotation::Rotated(second) = rotated else {
            panic!("expected rotation, got {rotated:?}");
        };
        assert_eq!(
            second.refresh.record.family_id,
            first.refresh.record.family_id
        );
        assert_ne!(second.session.record.id, first.session.record.id);
        assert!(
            sessions
                .authenticate(&first.session.session_token)
                .await
                .expect("authenticate")
                .is_none(),
            "the previous linked session is revoked on rotation"
        );
        assert!(
            sessions
                .authenticate(&second.session.session_token)
                .await
                .expect("authenticate")
                .is_some()
        );

        // Replaying the consumed token revokes the family and the currently
        // linked session.
        assert_eq!(
            manager
                .rotate_with_session_at(&first.refresh.token, now + Duration::from_secs(60))
                .await
                .expect("rotate"),
            LinkedRefreshRotation::ReuseDetected
        );
        assert!(
            sessions
                .authenticate(&second.session.session_token)
                .await
                .expect("authenticate")
                .is_none(),
            "linked session revoked after refresh reuse"
        );
        assert_eq!(
            manager
                .rotate_with_session_at("not-a-token", now)
                .await
                .expect("rotate"),
            LinkedRefreshRotation::Invalid
        );
        assert_eq!(
            manager
                .rotate_with_session_at("", now)
                .await
                .expect("rotate"),
            LinkedRefreshRotation::Invalid
        );

        // The linked API requires a configured session manager.
        let standalone = RefreshTokenManager::in_memory(config()).expect("refresh config");
        assert!(matches!(
            standalone
                .issue_with_session("user-1", vec![], vec![])
                .await,
            Err(AuthError::Config(_))
        ));
        assert!(matches!(
            standalone.rotate_with_session("token").await,
            Err(AuthError::Config(_))
        ));
    }

    #[test]
    fn zero_ttl_is_rejected() {
        assert!(matches!(
            RefreshTokenManager::in_memory(RefreshConfig {
                ttl: Duration::ZERO
            }),
            Err(AuthError::Config(_))
        ));
    }
}
