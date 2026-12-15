//! Hashed, scoped API keys.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::crypto::{constant_time_eq, random_hex, random_token, sha256_token};
use crate::error::AuthError;

/// Prefix of issued API keys.
pub const API_KEY_PREFIX: &str = "sfk_";
const ID_BYTES: usize = 12;

/// Stored metadata for an API key. The raw key is never stored.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiKeyRecord {
    /// Public lookup identifier (24 lowercase hex characters).
    pub id: String,
    /// SHA-256 hash of the full raw key, base64url encoded.
    pub key_hash: String,
    /// Subject this key acts as.
    pub subject: String,
    /// Roles granted to the key.
    pub roles: Vec<String>,
    /// Scopes granted to the key.
    pub scopes: Vec<String>,
    /// Creation time as Unix seconds.
    pub created_at: u64,
    /// Optional expiry as Unix seconds.
    pub expires_at: Option<u64>,
}

impl fmt::Debug for ApiKeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKeyRecord")
            .field("id", &self.id)
            .field("key_hash", &"[REDACTED]")
            .field("subject", &self.subject)
            .field("roles", &self.roles)
            .field("scopes", &self.scopes)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// An API key returned once at issuance.
#[derive(Clone, PartialEq, Eq)]
pub struct IssuedApiKey {
    /// Raw key to give to the caller. It cannot be recovered later.
    pub key: String,
    /// Stored record (contains only the hash).
    pub record: ApiKeyRecord,
}

impl fmt::Debug for IssuedApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedApiKey")
            .field("key", &"[REDACTED]")
            .field("record", &self.record)
            .finish()
    }
}

/// Backing store for API key records, keyed by [`ApiKeyRecord::id`].
#[async_trait]
pub trait ApiKeyStore: Send + Sync {
    /// Inserts a new record. An existing record with the same id must not be
    /// overwritten by callers; managers generate fresh random ids.
    async fn insert(&self, record: ApiKeyRecord) -> Result<(), AuthError>;
    /// Looks up a record by its public id.
    async fn get(&self, id: &str) -> Result<Option<ApiKeyRecord>, AuthError>;
    /// Deletes a record; returns whether it existed.
    async fn delete(&self, id: &str) -> Result<bool, AuthError>;
    /// Returns a snapshot of stored records (contains only key hashes, never
    /// raw keys).
    async fn list(&self) -> Result<Vec<ApiKeyRecord>, AuthError>;
}

/// In-memory API key store for examples, tests, and single-process services.
#[derive(Debug, Default)]
pub struct MemoryApiKeyStore {
    keys: RwLock<HashMap<String, ApiKeyRecord>>,
}

impl MemoryApiKeyStore {
    /// Creates an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl ApiKeyStore for MemoryApiKeyStore {
    async fn insert(&self, record: ApiKeyRecord) -> Result<(), AuthError> {
        self.keys.write().await.insert(record.id.clone(), record);
        Ok(())
    }

    async fn get(&self, id: &str) -> Result<Option<ApiKeyRecord>, AuthError> {
        Ok(self.keys.read().await.get(id).cloned())
    }

    async fn delete(&self, id: &str) -> Result<bool, AuthError> {
        Ok(self.keys.write().await.remove(id).is_some())
    }

    async fn list(&self) -> Result<Vec<ApiKeyRecord>, AuthError> {
        Ok(self.keys.read().await.values().cloned().collect())
    }
}

/// Issues, verifies, and revokes API keys.
///
/// Raw keys have the form `sfk_<24 hex id>_<43 char secret>`: the id selects a
/// record and the full key is hashed with SHA-256 for constant-time comparison
/// against the stored hash. A database leak therefore does not reveal usable
/// keys. Revocation deletes the record by id.
#[derive(Clone)]
pub struct ApiKeyManager {
    store: Arc<dyn ApiKeyStore>,
}

impl fmt::Debug for ApiKeyManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKeyManager").finish_non_exhaustive()
    }
}

impl ApiKeyManager {
    /// Creates a manager over `store`.
    #[must_use]
    pub fn new(store: Arc<dyn ApiKeyStore>) -> Self {
        Self { store }
    }

    /// Creates a manager backed by a new [`MemoryApiKeyStore`].
    #[must_use]
    pub fn in_memory() -> Self {
        Self::new(Arc::new(MemoryApiKeyStore::new()))
    }

    /// Issues a non-expiring API key using the current time.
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
    ) -> Result<IssuedApiKey, AuthError> {
        self.issue_at(SystemTime::now(), subject, roles, scopes, None)
            .await
    }

    /// Issues an API key with an optional expiry at an explicit time.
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
        expires_at: Option<SystemTime>,
    ) -> Result<IssuedApiKey, AuthError> {
        let id = random_hex(ID_BYTES)?;
        let secret = random_token(32)?;
        let key = format!("{API_KEY_PREFIX}{id}_{secret}");
        let record = ApiKeyRecord {
            id,
            key_hash: sha256_token(key.as_bytes()),
            subject: subject.into(),
            roles,
            scopes,
            created_at: unix_secs(now),
            expires_at: expires_at.map(unix_secs),
        };
        self.store.insert(record.clone()).await?;
        Ok(IssuedApiKey { key, record })
    }

    /// Verifies a raw API key using the current time.
    ///
    /// Returns `None` for malformed keys, unknown ids, hash mismatches, and
    /// expired keys. Expired records are deleted when encountered.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] if the store fails.
    pub async fn verify(&self, raw_key: &str) -> Result<Option<ApiKeyRecord>, AuthError> {
        self.verify_at(raw_key, SystemTime::now()).await
    }

    /// Verifies a raw API key at an explicit time.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] if the store fails.
    pub async fn verify_at(
        &self,
        raw_key: &str,
        now: SystemTime,
    ) -> Result<Option<ApiKeyRecord>, AuthError> {
        let Some((id, secret)) = parse_api_key(raw_key) else {
            return Ok(None);
        };
        if secret.len() != 43 {
            return Ok(None);
        }
        let Some(record) = self.store.get(id).await? else {
            return Ok(None);
        };
        let computed = sha256_token(raw_key.as_bytes());
        if !constant_time_eq(computed.as_bytes(), record.key_hash.as_bytes()) {
            return Ok(None);
        }
        if record
            .expires_at
            .is_some_and(|expires_at| unix_secs(now) >= expires_at)
        {
            let _ = self.store.delete(id).await;
            return Ok(None);
        }
        Ok(Some(record))
    }

    /// Revokes the key with the given public id. Returns whether it existed.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] if the store fails.
    pub async fn revoke(&self, id: &str) -> Result<bool, AuthError> {
        self.store.delete(id).await
    }

    /// Lists stored API key records (hashes only, never raw keys).
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] if the store fails.
    pub async fn list(&self) -> Result<Vec<ApiKeyRecord>, AuthError> {
        self.store.list().await
    }
}

fn parse_api_key(raw_key: &str) -> Option<(&str, &str)> {
    if raw_key.len() > 256 {
        return None;
    }
    let mut parts = raw_key.splitn(3, '_');
    let prefix = parts.next()?;
    let id = parts.next()?;
    let secret = parts.next()?;
    if prefix != "sfk"
        || id.len() != ID_BYTES * 2
        || !id.bytes().all(|byte| byte.is_ascii_hexdigit())
        || secret.is_empty()
    {
        return None;
    }
    Some((id, secret))
}

fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn issued_keys_verify_and_are_never_stored_in_clear() {
        let manager = ApiKeyManager::in_memory();
        let issued = manager
            .issue(
                "service-1",
                vec!["service".to_owned()],
                vec!["todos:read".to_owned()],
            )
            .await
            .expect("key issued");

        assert!(issued.key.starts_with("sfk_"));
        assert_eq!(issued.key.len(), 4 + 24 + 1 + 43);
        assert_ne!(issued.record.key_hash, issued.key);
        assert!(!issued.record.key_hash.contains(&issued.key));
        let debug = format!("{issued:?}");
        assert!(!debug.contains(&issued.key));
        assert!(debug.contains("[REDACTED]"));
        assert!(!format!("{:?}", issued.record).contains(&issued.record.key_hash));

        let verified = manager
            .verify(&issued.key)
            .await
            .expect("lookup")
            .expect("valid key");
        assert_eq!(verified.subject, "service-1");
        assert_eq!(verified.scopes, vec!["todos:read".to_owned()]);
    }

    #[tokio::test]
    async fn tampered_unknown_and_malformed_keys_are_rejected() {
        let manager = ApiKeyManager::in_memory();
        let first = manager.issue("a", vec![], vec![]).await.expect("key");
        let second = manager.issue("b", vec![], vec![]).await.expect("key");

        // Same id, different secret.
        let (id, _) = parse_api_key(&first.key).expect("parses");
        let wrong_secret = second.key.rsplit_once('_').expect("secret").1;
        let tampered = format!("sfk_{id}_{wrong_secret}");

        assert!(manager.verify(&tampered).await.expect("lookup").is_none());
        assert!(manager.verify("").await.expect("lookup").is_none());
        assert!(manager.verify("sfk_short").await.expect("lookup").is_none());
        assert!(manager.verify("not-a-key").await.expect("lookup").is_none());
        assert!(
            manager
                .verify(&format!("{}x", first.key))
                .await
                .expect("lookup")
                .is_none()
        );
    }

    #[tokio::test]
    async fn expiry_and_revocation_take_effect() {
        let manager = ApiKeyManager::in_memory();
        let start = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let issued = manager
            .issue_at(
                start,
                "service-1",
                vec![],
                vec![],
                Some(start + Duration::from_secs(60)),
            )
            .await
            .expect("key issued");

        assert!(
            manager
                .verify_at(&issued.key, start + Duration::from_secs(59))
                .await
                .expect("lookup")
                .is_some()
        );
        assert!(
            manager
                .verify_at(&issued.key, start + Duration::from_secs(60))
                .await
                .expect("lookup")
                .is_none()
        );
        // Expired key record was deleted, so even a clock rollback fails.
        assert!(
            manager
                .verify_at(&issued.key, start + Duration::from_secs(1))
                .await
                .expect("lookup")
                .is_none()
        );

        let live = manager
            .issue("service-2", vec![], vec![])
            .await
            .expect("key");
        assert!(manager.revoke(&live.record.id).await.expect("revoke"));
        assert!(!manager.revoke(&live.record.id).await.expect("revoke"));
        assert!(manager.verify(&live.key).await.expect("lookup").is_none());
    }
}
