//! Redis-backed implementations of the session, refresh-token, and API-key
//! stores for multi-instance deployments.
//!
//! Token/key hashes are the only credentials stored (never raw values). Each
//! session/refresh record is a Redis hash of scalar fields plus JSON-encoded
//! `roles`/`scopes` arrays; Lua scripts update scalar fields atomically across
//! instances without rewriting arrays. API-key records are opaque JSON strings
//! in one hash. Multi-key Lua scripts assume a single Redis primary/shared
//! slot. Expired records are rejected by the managers and removed when
//! encountered; operators should periodically clean stale hash/keys for large
//! deployments because these keys have no per-record TTL.

use std::collections::HashMap;
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use redis::Script;
use redis::aio::ConnectionManager;

use crate::api_key::{ApiKeyRecord, ApiKeyStore};
use crate::crypto::sha256_token;
use crate::error::AuthError;
use crate::mfa::{MfaChallenge, MfaChallengeStore};
use crate::recent_auth::RecentAuthStore;
use crate::refresh::{RefreshTokenRecord, RefreshTokenStore};
use crate::session::{SessionRecord, SessionStore};
use crate::throttle::{LoginDecision, LoginLimiterConfig, LoginThrottle};

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

const DEFAULT_PREFIX: &str = "sefir:auth";

fn store_error(error: redis::RedisError) -> AuthError {
    AuthError::Store(format!("Redis auth store error: {error}"))
}

async fn connect_manager(url: &str) -> Result<ConnectionManager, AuthError> {
    let client = redis::Client::open(url)
        .map_err(|error| AuthError::Config(format!("invalid Redis URL: {error}")))?;
    ConnectionManager::new(client)
        .await
        .map_err(|error| AuthError::Store(format!("Redis connection failed: {error}")))
}

async fn hgetall(
    conn: &mut ConnectionManager,
    key: &str,
) -> Result<HashMap<String, String>, AuthError> {
    let flat: Vec<String> = redis::cmd("HGETALL")
        .arg(key)
        .query_async(conn)
        .await
        .map_err(store_error)?;
    let mut map = HashMap::with_capacity(flat.len() / 2);
    for pair in flat.as_chunks::<2>().0 {
        map.insert(pair[0].clone(), pair[1].clone());
    }
    Ok(map)
}

fn required(map: &HashMap<String, String>, field: &str, kind: &str) -> Result<String, AuthError> {
    map.get(field)
        .cloned()
        .ok_or_else(|| AuthError::Store(format!("{kind} record is missing field `{field}`")))
}

fn required_u64(map: &HashMap<String, String>, field: &str, kind: &str) -> Result<u64, AuthError> {
    required(map, field, kind)?
        .parse::<u64>()
        .map_err(|_| AuthError::Store(format!("{kind} record field `{field}` is not an integer")))
}

fn optional_u64(
    map: &HashMap<String, String>,
    field: &str,
    kind: &str,
) -> Result<Option<u64>, AuthError> {
    map.get(field)
        .map(|value| {
            value.parse::<u64>().map_err(|_| {
                AuthError::Store(format!("{kind} record field `{field}` is not an integer"))
            })
        })
        .transpose()
}

fn string_list(value: &str, field: &str, kind: &str) -> Result<Vec<String>, AuthError> {
    serde_json::from_str(value)
        .map_err(|error| AuthError::Store(format!("{kind} record `{field}` is invalid: {error}")))
}

fn push_fields(args: &mut Vec<String>, fields: impl IntoIterator<Item = (String, String)>) {
    for (field, value) in fields {
        args.push(field);
        args.push(value);
    }
}

// ---------- Sessions ----------

const SESSION_INSERT: &str = r#"
if redis.call('EXISTS', KEYS[1]) == 1 then return 0 end
for i = 2, #ARGV, 2 do
  redis.call('HSET', KEYS[1], ARGV[i], ARGV[i + 1])
end
redis.call('SADD', KEYS[2], KEYS[1])
redis.call('HSET', KEYS[3], ARGV[1], KEYS[1])
return 1
"#;

const SESSION_TOUCH: &str = r#"
if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
redis.call('HSET', KEYS[1], 'last_seen_at', ARGV[1], 'idle_expires_at', ARGV[2])
return 1
"#;

const SESSION_DELETE: &str = r#"
if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
local id = redis.call('HGET', KEYS[1], 'id')
redis.call('DEL', KEYS[1])
redis.call('SREM', KEYS[2], KEYS[1])
if id then redis.call('HDEL', KEYS[3], id) end
return 1
"#;

const SESSION_DELETE_BY_ID: &str = r#"
local record_key = redis.call('HGET', KEYS[2], ARGV[1])
if not record_key then return 0 end
redis.call('DEL', record_key)
redis.call('SREM', KEYS[1], record_key)
redis.call('HDEL', KEYS[2], ARGV[1])
return 1
"#;

const SESSION_PURGE: &str = r#"
local keys = redis.call('SMEMBERS', KEYS[1])
local now = tonumber(ARGV[1])
local removed = 0
for _, key in ipairs(keys) do
  local idle = redis.call('HGET', key, 'idle_expires_at')
  local absolute = redis.call('HGET', key, 'absolute_expires_at')
  if idle and absolute and (tonumber(idle) <= now or tonumber(absolute) <= now) then
    local id = redis.call('HGET', key, 'id')
    redis.call('DEL', key)
    redis.call('SREM', KEYS[1], key)
    if id then redis.call('HDEL', KEYS[2], id) end
    removed = removed + 1
  end
end
return removed
"#;

/// Redis-backed [`SessionStore`].
///
/// Each session is a Redis hash `<prefix>:session:<token_hash>` plus sets for
/// listing and a public-id index for admin revocation; `touch` atomically
/// updates only the two timestamp fields, leaving JSON arrays untouched.
#[derive(Clone)]
pub struct RedisSessionStore {
    manager: ConnectionManager,
    prefix: String,
    insert_script: Script,
    touch_script: Script,
    delete_script: Script,
    delete_by_id_script: Script,
    purge_script: Script,
}

impl fmt::Debug for RedisSessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisSessionStore")
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

impl RedisSessionStore {
    /// Connects to Redis and returns a session store using the default prefix.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for an invalid URL or
    /// [`AuthError::Store`] when the connection fails.
    pub async fn connect(url: &str) -> Result<Self, AuthError> {
        Ok(Self::from_manager(connect_manager(url).await?))
    }

    /// Wraps an existing Redis connection manager.
    #[must_use]
    pub fn from_manager(manager: ConnectionManager) -> Self {
        Self {
            manager,
            prefix: DEFAULT_PREFIX.to_owned(),
            insert_script: Script::new(SESSION_INSERT),
            touch_script: Script::new(SESSION_TOUCH),
            delete_script: Script::new(SESSION_DELETE),
            delete_by_id_script: Script::new(SESSION_DELETE_BY_ID),
            purge_script: Script::new(SESSION_PURGE),
        }
    }

    /// Sets the Redis key prefix (defaults to `sefir:auth`).
    #[must_use]
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    /// Deletes sessions whose idle or absolute expiry is at or before the
    /// current Unix time, returning how many sessions and public-id indexes
    /// were removed. Run periodically for large deployments.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] if Redis fails.
    pub async fn purge_expired(&self) -> Result<usize, AuthError> {
        self.purge_expired_at(now_secs()).await
    }

    /// Deletes sessions expired at `now_secs` (Unix seconds).
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] if Redis fails.
    pub async fn purge_expired_at(&self, now_secs: u64) -> Result<usize, AuthError> {
        let mut conn = self.manager.clone();
        let removed: i64 = self
            .purge_script
            .key(self.hashes_key())
            .key(self.ids_key())
            .arg(now_secs)
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        Ok(usize::try_from(removed).unwrap_or(0))
    }

    fn record_key(&self, token_hash: &str) -> String {
        format!("{}:session:{token_hash}", self.prefix)
    }

    fn hashes_key(&self) -> String {
        format!("{}:session_hashes", self.prefix)
    }

    fn ids_key(&self) -> String {
        format!("{}:session_ids", self.prefix)
    }

    fn parse(map: &HashMap<String, String>) -> Result<Option<SessionRecord>, AuthError> {
        if map.is_empty() {
            return Ok(None);
        }
        Ok(Some(SessionRecord {
            id: required(map, "id", "session")?,
            subject: required(map, "subject", "session")?,
            roles: string_list(&required(map, "roles", "session")?, "roles", "session")?,
            scopes: string_list(&required(map, "scopes", "session")?, "scopes", "session")?,
            created_at: required_u64(map, "created_at", "session")?,
            last_seen_at: required_u64(map, "last_seen_at", "session")?,
            idle_expires_at: required_u64(map, "idle_expires_at", "session")?,
            absolute_expires_at: required_u64(map, "absolute_expires_at", "session")?,
            csrf_hash: required(map, "csrf_hash", "session")?,
        }))
    }
}

#[async_trait]
impl SessionStore for RedisSessionStore {
    async fn insert(&self, token_hash: &str, record: SessionRecord) -> Result<(), AuthError> {
        let roles = serde_json::to_string(&record.roles)
            .map_err(|error| AuthError::Store(format!("session roles encode failed: {error}")))?;
        let scopes = serde_json::to_string(&record.scopes)
            .map_err(|error| AuthError::Store(format!("session scopes encode failed: {error}")))?;
        let mut fields = Vec::new();
        push_fields(
            &mut fields,
            [
                ("id".to_owned(), record.id.clone()),
                ("subject".to_owned(), record.subject),
                ("roles".to_owned(), roles),
                ("scopes".to_owned(), scopes),
                ("created_at".to_owned(), record.created_at.to_string()),
                ("last_seen_at".to_owned(), record.last_seen_at.to_string()),
                (
                    "idle_expires_at".to_owned(),
                    record.idle_expires_at.to_string(),
                ),
                (
                    "absolute_expires_at".to_owned(),
                    record.absolute_expires_at.to_string(),
                ),
                ("csrf_hash".to_owned(), record.csrf_hash),
            ],
        );
        let mut conn = self.manager.clone();
        let mut invocation = self.insert_script.prepare_invoke();
        invocation
            .key(self.record_key(token_hash))
            .key(self.hashes_key())
            .key(self.ids_key())
            .arg(&record.id);
        for value in &fields {
            invocation.arg(value);
        }
        let inserted: i64 = invocation
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        if inserted == 0 {
            return Err(AuthError::Store(
                "session token hash already exists".to_owned(),
            ));
        }
        Ok(())
    }

    async fn get(&self, token_hash: &str) -> Result<Option<SessionRecord>, AuthError> {
        let mut conn = self.manager.clone();
        let map = hgetall(&mut conn, &self.record_key(token_hash)).await?;
        Self::parse(&map)
    }

    async fn touch(
        &self,
        token_hash: &str,
        last_seen_at: u64,
        idle_expires_at: u64,
    ) -> Result<(), AuthError> {
        let mut conn = self.manager.clone();
        let _: i64 = self
            .touch_script
            .key(self.record_key(token_hash))
            .arg(last_seen_at)
            .arg(idle_expires_at)
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        Ok(())
    }

    async fn delete(&self, token_hash: &str) -> Result<bool, AuthError> {
        let mut conn = self.manager.clone();
        let removed: i64 = self
            .delete_script
            .key(self.record_key(token_hash))
            .key(self.hashes_key())
            .key(self.ids_key())
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        Ok(removed == 1)
    }

    async fn delete_by_id(&self, id: &str) -> Result<bool, AuthError> {
        let mut conn = self.manager.clone();
        let removed: i64 = self
            .delete_by_id_script
            .key(self.hashes_key())
            .key(self.ids_key())
            .arg(id)
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        Ok(removed == 1)
    }

    async fn list(&self) -> Result<Vec<SessionRecord>, AuthError> {
        let mut conn = self.manager.clone();
        let hashes: Vec<String> = redis::cmd("SMEMBERS")
            .arg(self.hashes_key())
            .query_async(&mut conn)
            .await
            .map_err(store_error)?;
        let mut sessions = Vec::with_capacity(hashes.len());
        for key in hashes {
            let map = hgetall(&mut conn, &key).await?;
            if let Some(record) = Self::parse(&map)? {
                sessions.push(record);
            }
        }
        Ok(sessions)
    }
}

// ---------- Refresh tokens ----------

const REFRESH_INSERT: &str = r#"
if redis.call('EXISTS', KEYS[1]) == 1 then return 0 end
for i = 1, #ARGV, 2 do
  redis.call('HSET', KEYS[1], ARGV[i], ARGV[i + 1])
end
redis.call('SADD', KEYS[2], KEYS[1])
redis.call('SADD', KEYS[3], KEYS[1])
return 1
"#;

const REFRESH_CONSUME: &str = r#"
if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
if redis.call('HEXISTS', KEYS[1], 'consumed_at') == 1 then return 0 end
if redis.call('HEXISTS', KEYS[1], 'revoked_at') == 1 then return 0 end
redis.call('HSET', KEYS[1], 'consumed_at', ARGV[1], 'replaced_by', ARGV[2])
return 1
"#;

const REFRESH_REVOKE: &str = r#"
if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
if redis.call('HEXISTS', KEYS[1], 'revoked_at') == 1 then return 0 end
redis.call('HSET', KEYS[1], 'revoked_at', ARGV[1])
return 1
"#;

const REFRESH_REVOKE_FAMILY: &str = r#"
local children = redis.call('SMEMBERS', KEYS[1])
local changed = 0
for _, key in ipairs(children) do
  if redis.call('EXISTS', key) == 1 then
    if redis.call('HEXISTS', key, 'revoked_at') == 0 then
      redis.call('HSET', key, 'revoked_at', ARGV[1])
      changed = changed + 1
    end
  end
end
return changed
"#;

const REFRESH_FAMILY_SESSIONS: &str = r#"
local children = redis.call('SMEMBERS', KEYS[1])
local sessions = {}
for _, key in ipairs(children) do
  local session_id = redis.call('HGET', key, 'session_id')
  if session_id then table.insert(sessions, session_id) end
end
return sessions
"#;

const REFRESH_PURGE: &str = r#"
local records = redis.call('SMEMBERS', KEYS[1])
local now = tonumber(ARGV[1])
local family_prefix = ARGV[2]
local removed = 0
for _, key in ipairs(records) do
  local expires = redis.call('HGET', key, 'expires_at')
  if expires and tonumber(expires) <= now then
    local family = redis.call('HGET', key, 'family_id')
    redis.call('DEL', key)
    redis.call('SREM', KEYS[1], key)
    if family then redis.call('SREM', family_prefix .. family, key) end
    removed = removed + 1
  end
end
return removed
"#;

/// Redis-backed [`RefreshTokenStore`].
///
/// Records are hashes `<prefix>:refresh_token:<token_hash>`; each family and
/// the list index are sets of record keys. Consume/reuse/revocation checks and
/// updates run atomically in Lua without rewriting JSON arrays.
#[derive(Clone)]
pub struct RedisRefreshTokenStore {
    manager: ConnectionManager,
    prefix: String,
    insert_script: Script,
    consume_script: Script,
    revoke_script: Script,
    revoke_family_script: Script,
    family_sessions_script: Script,
    purge_script: Script,
}

impl fmt::Debug for RedisRefreshTokenStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisRefreshTokenStore")
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

impl RedisRefreshTokenStore {
    /// Connects to Redis and creates a refresh-token store.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] or [`AuthError::Store`] on URL/connection
    /// errors.
    pub async fn connect(url: &str) -> Result<Self, AuthError> {
        Ok(Self::from_manager(connect_manager(url).await?))
    }

    /// Wraps an existing Redis connection manager.
    #[must_use]
    pub fn from_manager(manager: ConnectionManager) -> Self {
        Self {
            manager,
            prefix: DEFAULT_PREFIX.to_owned(),
            insert_script: Script::new(REFRESH_INSERT),
            consume_script: Script::new(REFRESH_CONSUME),
            revoke_script: Script::new(REFRESH_REVOKE),
            revoke_family_script: Script::new(REFRESH_REVOKE_FAMILY),
            family_sessions_script: Script::new(REFRESH_FAMILY_SESSIONS),
            purge_script: Script::new(REFRESH_PURGE),
        }
    }

    /// Sets the Redis key prefix.
    #[must_use]
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    /// Deletes refresh tokens expired at the current Unix time, removing them
    /// from list and family sets as well; returns how many were removed.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] if Redis fails.
    pub async fn purge_expired(&self) -> Result<usize, AuthError> {
        self.purge_expired_at(now_secs()).await
    }

    /// Deletes refresh tokens expired at `now_secs` (Unix seconds).
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] if Redis fails.
    pub async fn purge_expired_at(&self, now_secs: u64) -> Result<usize, AuthError> {
        let mut conn = self.manager.clone();
        let removed: i64 = self
            .purge_script
            .key(self.hashes_key())
            .arg(now_secs)
            .arg(self.family_key(""))
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        Ok(usize::try_from(removed).unwrap_or(0))
    }

    fn record_key(&self, token_hash: &str) -> String {
        format!("{}:refresh_token:{token_hash}", self.prefix)
    }

    fn family_key(&self, family_id: &str) -> String {
        format!("{}:refresh_family:{family_id}", self.prefix)
    }

    fn hashes_key(&self) -> String {
        format!("{}:refresh_hashes", self.prefix)
    }

    fn parse(map: &HashMap<String, String>) -> Result<Option<RefreshTokenRecord>, AuthError> {
        if map.is_empty() {
            return Ok(None);
        }
        Ok(Some(RefreshTokenRecord {
            token_hash: required(map, "token_hash", "refresh token")?,
            family_id: required(map, "family_id", "refresh token")?,
            subject: required(map, "subject", "refresh token")?,
            roles: string_list(
                &required(map, "roles", "refresh token")?,
                "roles",
                "refresh token",
            )?,
            scopes: string_list(
                &required(map, "scopes", "refresh token")?,
                "scopes",
                "refresh token",
            )?,
            created_at: required_u64(map, "created_at", "refresh token")?,
            expires_at: required_u64(map, "expires_at", "refresh token")?,
            consumed_at: optional_u64(map, "consumed_at", "refresh token")?,
            replaced_by: map.get("replaced_by").cloned(),
            revoked_at: optional_u64(map, "revoked_at", "refresh token")?,
            session_id: map.get("session_id").cloned(),
        }))
    }
}

#[async_trait]
impl RefreshTokenStore for RedisRefreshTokenStore {
    async fn insert(&self, record: RefreshTokenRecord) -> Result<(), AuthError> {
        let roles = serde_json::to_string(&record.roles).map_err(|error| {
            AuthError::Store(format!("refresh token roles encode failed: {error}"))
        })?;
        let scopes = serde_json::to_string(&record.scopes).map_err(|error| {
            AuthError::Store(format!("refresh token scopes encode failed: {error}"))
        })?;
        let mut args = Vec::new();
        push_fields(
            &mut args,
            [
                ("token_hash".to_owned(), record.token_hash.clone()),
                ("family_id".to_owned(), record.family_id.clone()),
                ("subject".to_owned(), record.subject.clone()),
                ("roles".to_owned(), roles),
                ("scopes".to_owned(), scopes),
                ("created_at".to_owned(), record.created_at.to_string()),
                ("expires_at".to_owned(), record.expires_at.to_string()),
            ],
        );
        if let Some(consumed_at) = record.consumed_at {
            push_fields(
                &mut args,
                [("consumed_at".to_owned(), consumed_at.to_string())],
            );
        }
        if let Some(replaced_by) = &record.replaced_by {
            push_fields(&mut args, [("replaced_by".to_owned(), replaced_by.clone())]);
        }
        if let Some(revoked_at) = record.revoked_at {
            push_fields(
                &mut args,
                [("revoked_at".to_owned(), revoked_at.to_string())],
            );
        }
        if let Some(session_id) = &record.session_id {
            push_fields(&mut args, [("session_id".to_owned(), session_id.clone())]);
        }
        let record_key = self.record_key(&record.token_hash);
        let mut conn = self.manager.clone();
        let mut invocation = self.insert_script.prepare_invoke();
        invocation
            .key(record_key)
            .key(self.family_key(&record.family_id))
            .key(self.hashes_key());
        for value in &args {
            invocation.arg(value);
        }
        let inserted: i64 = invocation
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        if inserted == 0 {
            return Err(AuthError::Store(
                "refresh token hash already exists".to_owned(),
            ));
        }
        Ok(())
    }

    async fn get(&self, token_hash: &str) -> Result<Option<RefreshTokenRecord>, AuthError> {
        let mut conn = self.manager.clone();
        let map = hgetall(&mut conn, &self.record_key(token_hash)).await?;
        Self::parse(&map)
    }

    async fn consume(
        &self,
        token_hash: &str,
        consumed_at: u64,
        replaced_by: &str,
    ) -> Result<bool, AuthError> {
        let mut conn = self.manager.clone();
        let consumed: i64 = self
            .consume_script
            .key(self.record_key(token_hash))
            .arg(consumed_at)
            .arg(replaced_by)
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        Ok(consumed == 1)
    }

    async fn revoke_family(&self, family_id: &str, revoked_at: u64) -> Result<usize, AuthError> {
        let mut conn = self.manager.clone();
        let changed: i64 = self
            .revoke_family_script
            .key(self.family_key(family_id))
            .arg(revoked_at)
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        Ok(usize::try_from(changed).unwrap_or(0))
    }

    async fn revoke(&self, token_hash: &str, revoked_at: u64) -> Result<bool, AuthError> {
        let mut conn = self.manager.clone();
        let changed: i64 = self
            .revoke_script
            .key(self.record_key(token_hash))
            .arg(revoked_at)
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        Ok(changed == 1)
    }

    async fn family_session_ids(&self, family_id: &str) -> Result<Vec<String>, AuthError> {
        let mut conn = self.manager.clone();
        let mut ids: Vec<String> = self
            .family_sessions_script
            .key(self.family_key(family_id))
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        ids.sort();
        ids.dedup();
        Ok(ids)
    }

    async fn list(&self) -> Result<Vec<RefreshTokenRecord>, AuthError> {
        let mut conn = self.manager.clone();
        let hashes: Vec<String> = redis::cmd("SMEMBERS")
            .arg(self.hashes_key())
            .query_async(&mut conn)
            .await
            .map_err(store_error)?;
        let mut records = Vec::with_capacity(hashes.len());
        for key in hashes {
            let map = hgetall(&mut conn, &key).await?;
            if let Some(record) = Self::parse(&map)? {
                records.push(record);
            }
        }
        Ok(records)
    }
}

// ---------- API keys ----------

/// Redis-backed [`ApiKeyStore`].
///
/// API-key records are opaque JSON strings in `<prefix>:api_keys` (field =
/// public key id, no raw key). Inserts use `HSETNX` so existing ids are never
/// overwritten.
#[derive(Clone)]
pub struct RedisApiKeyStore {
    manager: ConnectionManager,
    prefix: String,
}

impl fmt::Debug for RedisApiKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisApiKeyStore")
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

impl RedisApiKeyStore {
    /// Connects to Redis and creates an API-key store.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] or [`AuthError::Store`] on URL/connection
    /// errors.
    pub async fn connect(url: &str) -> Result<Self, AuthError> {
        Ok(Self::from_manager(connect_manager(url).await?))
    }

    /// Wraps an existing Redis connection manager.
    #[must_use]
    pub fn from_manager(manager: ConnectionManager) -> Self {
        Self {
            manager,
            prefix: DEFAULT_PREFIX.to_owned(),
        }
    }

    /// Sets the Redis key prefix.
    #[must_use]
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    /// Deletes API keys with an expiry at or before the current Unix time,
    /// returning how many were removed.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] if Redis fails or a stored record cannot be
    /// decoded.
    pub async fn purge_expired(&self) -> Result<usize, AuthError> {
        self.purge_expired_at(now_secs()).await
    }

    /// Deletes API keys expired at `now_secs` (Unix seconds).
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] if Redis fails or a stored record cannot be
    /// decoded.
    pub async fn purge_expired_at(&self, now_secs: u64) -> Result<usize, AuthError> {
        let mut conn = self.manager.clone();
        let raw: Vec<String> = redis::cmd("HVALS")
            .arg(self.keys_key())
            .query_async(&mut conn)
            .await
            .map_err(store_error)?;
        let mut removed = 0;
        for json in raw {
            let record: ApiKeyRecord = serde_json::from_str(&json)
                .map_err(|error| AuthError::Store(format!("API key decode failed: {error}")))?;
            if record
                .expires_at
                .is_some_and(|expires_at| expires_at <= now_secs)
            {
                let count: i64 = redis::cmd("HDEL")
                    .arg(self.keys_key())
                    .arg(&record.id)
                    .query_async(&mut conn)
                    .await
                    .map_err(store_error)?;
                removed += usize::try_from(count).unwrap_or(0);
            }
        }
        Ok(removed)
    }

    fn keys_key(&self) -> String {
        format!("{}:api_keys", self.prefix)
    }
}

#[async_trait]
impl ApiKeyStore for RedisApiKeyStore {
    async fn insert(&self, record: ApiKeyRecord) -> Result<(), AuthError> {
        let encoded = serde_json::to_string(&record)
            .map_err(|error| AuthError::Store(format!("API key serialization failed: {error}")))?;
        let mut conn = self.manager.clone();
        let inserted: bool = redis::cmd("HSETNX")
            .arg(self.keys_key())
            .arg(&record.id)
            .arg(encoded)
            .query_async(&mut conn)
            .await
            .map_err(store_error)?;
        if !inserted {
            return Err(AuthError::Store("API key id already exists".to_owned()));
        }
        Ok(())
    }

    async fn get(&self, id: &str) -> Result<Option<ApiKeyRecord>, AuthError> {
        let mut conn = self.manager.clone();
        let raw: Option<String> = redis::cmd("HGET")
            .arg(self.keys_key())
            .arg(id)
            .query_async(&mut conn)
            .await
            .map_err(store_error)?;
        raw.map(|json| {
            serde_json::from_str(&json)
                .map_err(|error| AuthError::Store(format!("API key decode failed: {error}")))
        })
        .transpose()
    }

    async fn delete(&self, id: &str) -> Result<bool, AuthError> {
        let mut conn = self.manager.clone();
        let removed: i64 = redis::cmd("HDEL")
            .arg(self.keys_key())
            .arg(id)
            .query_async(&mut conn)
            .await
            .map_err(store_error)?;
        Ok(removed == 1)
    }

    async fn list(&self) -> Result<Vec<ApiKeyRecord>, AuthError> {
        let mut conn = self.manager.clone();
        let raw: Vec<String> = redis::cmd("HVALS")
            .arg(self.keys_key())
            .query_async(&mut conn)
            .await
            .map_err(store_error)?;
        raw.iter()
            .map(|json| {
                serde_json::from_str(json)
                    .map_err(|error| AuthError::Store(format!("API key decode failed: {error}")))
            })
            .collect()
    }
}

// ---------- Shared recent re-authentication ----------

/// Redis-backed [`RecentAuthStore`] sharing recent re-authentication windows
/// across instances.
///
/// Keys are `<prefix>:recent:<session_id>` with the expiry Unix timestamp as
/// value and a Redis TTL of the configured window (expired keys are removed by
/// Redis). Values are checked against the caller clock for `is_fresh_at`;
/// instances should have synchronized clocks.
#[derive(Clone)]
pub struct RedisRecentAuth {
    manager: ConnectionManager,
    prefix: String,
    ttl_secs: u64,
}

impl fmt::Debug for RedisRecentAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisRecentAuth")
            .field("prefix", &self.prefix)
            .field("ttl_secs", &self.ttl_secs)
            .finish_non_exhaustive()
    }
}

impl RedisRecentAuth {
    /// Connects to Redis with the given freshness window.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for an invalid window or URL and
    /// [`AuthError::Store`] on connection failure.
    pub async fn connect(url: &str, ttl: Duration) -> Result<Self, AuthError> {
        Self::from_manager(connect_manager(url).await?, ttl)
    }

    /// Wraps an existing Redis connection manager.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] when `ttl` is zero or too large.
    pub fn from_manager(manager: ConnectionManager, ttl: Duration) -> Result<Self, AuthError> {
        if ttl.is_zero() || ttl.as_secs() > i64::MAX as u64 {
            return Err(AuthError::Config(
                "recent auth ttl must be positive and fit in i64 seconds".to_owned(),
            ));
        }
        Ok(Self {
            manager,
            prefix: DEFAULT_PREFIX.to_owned(),
            ttl_secs: ttl.as_secs(),
        })
    }

    /// Sets the Redis key prefix.
    #[must_use]
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    fn key(&self, session_id: &str) -> Result<String, AuthError> {
        if session_id.is_empty() || session_id.len() > 256 {
            return Err(AuthError::Config(
                "recent authentication session id must be 1..=256 bytes".to_owned(),
            ));
        }
        Ok(format!("{}:recent:{session_id}", self.prefix))
    }

    /// Marks `session_id` fresh at `now`, returning its expiry Unix timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for an invalid session id or
    /// [`AuthError::Store`] on Redis failure.
    pub async fn mark_at(&self, session_id: &str, now: SystemTime) -> Result<u64, AuthError> {
        let key = self.key(session_id)?;
        let now_secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let expires_at = now_secs.saturating_add(self.ttl_secs);
        let mut conn = self.manager.clone();
        redis::cmd("SET")
            .arg(key)
            .arg(expires_at)
            .arg("EX")
            .arg(self.ttl_secs)
            .query_async::<()>(&mut conn)
            .await
            .map_err(store_error)?;
        Ok(expires_at)
    }

    /// Marks `session_id` fresh using the current time.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] or [`AuthError::Store`].
    pub async fn mark(&self, session_id: &str) -> Result<u64, AuthError> {
        self.mark_at(session_id, SystemTime::now()).await
    }

    /// Returns whether `session_id` is fresh at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] on Redis failure or a corrupt value.
    pub async fn is_fresh_at(&self, session_id: &str, now: SystemTime) -> Result<bool, AuthError> {
        if session_id.is_empty() || session_id.len() > 256 {
            return Ok(false);
        }
        let key = format!("{}:recent:{session_id}", self.prefix);
        let mut conn = self.manager.clone();
        let raw: Option<String> = redis::cmd("GET")
            .arg(key)
            .query_async(&mut conn)
            .await
            .map_err(store_error)?;
        let Some(raw) = raw else {
            return Ok(false);
        };
        let expires_at = raw
            .parse::<u64>()
            .map_err(|_| AuthError::Store("recent auth value is corrupt".to_owned()))?;
        let now_secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        Ok(expires_at > now_secs)
    }

    /// Returns whether `session_id` is fresh now.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] on Redis failure or a corrupt value.
    pub async fn is_fresh(&self, session_id: &str) -> Result<bool, AuthError> {
        self.is_fresh_at(session_id, SystemTime::now()).await
    }

    /// Clears freshness for `session_id`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] on Redis failure.
    pub async fn revoke(&self, session_id: &str) -> Result<(), AuthError> {
        if session_id.is_empty() || session_id.len() > 256 {
            return Ok(());
        }
        let mut conn = self.manager.clone();
        redis::cmd("DEL")
            .arg(format!("{}:recent:{session_id}", self.prefix))
            .query_async::<i64>(&mut conn)
            .await
            .map_err(store_error)?;
        Ok(())
    }
}

#[async_trait]
impl RecentAuthStore for RedisRecentAuth {
    async fn mark(&self, session_id: &str) -> Result<u64, AuthError> {
        RedisRecentAuth::mark(self, session_id).await
    }

    async fn is_fresh(&self, session_id: &str) -> Result<bool, AuthError> {
        RedisRecentAuth::is_fresh(self, session_id).await
    }

    async fn revoke(&self, session_id: &str) -> Result<(), AuthError> {
        RedisRecentAuth::revoke(self, session_id).await
    }
}

// ---------- Shared login throttle ----------

const LOGIN_KEY_DOMAIN: &[u8] = b"sefir-login-limiter-v1:";

const LOGIN_CHECK: &str = r#"
local t = redis.call('TIME')
local now = tonumber(t[1])
local locked = tonumber(redis.call('HGET', KEYS[1], 'locked_until') or '0')
if locked ~= 0 then
  if locked > now then
    return {0, locked - now}
  end
  redis.call('DEL', KEYS[1])
end
return {1, 0}
"#;

const LOGIN_FAILURE: &str = r#"
local t = redis.call('TIME')
local now = tonumber(t[1])
local max_failures = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local lockout = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])
local locked = tonumber(redis.call('HGET', KEYS[1], 'locked_until') or '0')
if locked > now then
  return {0, locked - now}
end
local window_start = 0
local failures = 0
if locked == 0 then
  window_start = tonumber(redis.call('HGET', KEYS[1], 'window_start') or '0')
  failures = tonumber(redis.call('HGET', KEYS[1], 'failures') or '0')
end
if window_start == 0 or now - window_start >= window then
  window_start = now
  failures = 0
end
failures = failures + 1
local locked_until = 0
if failures >= max_failures then
  locked_until = now + lockout
end
redis.call('HSET', KEYS[1], 'window_start', window_start, 'failures', failures, 'locked_until', locked_until)
redis.call('EXPIRE', KEYS[1], ttl)
return {1, locked_until - now}
"#;

/// Redis-backed [`LoginThrottle`] sharing per-account lockout across
/// instances with Lua scripts using Redis server time.
///
/// Durations are handled in whole seconds (sub-second values are clamped up to
/// 1 second). Account identifiers are normalized (trim + lowercase) and hashed
/// with SHA-256 under a fixed domain before use in keys; raw account names are
/// never stored. State keys expire after the larger of the failure window and
/// lockout plus one second.
#[derive(Clone)]
pub struct RedisLoginLimiter {
    manager: ConnectionManager,
    config: LoginLimiterConfig,
    prefix: String,
    check_script: Script,
    failure_script: Script,
}

impl fmt::Debug for RedisLoginLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisLoginLimiter")
            .field("config", &self.config)
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

impl RedisLoginLimiter {
    /// Connects to Redis with `config`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for invalid config/URL and
    /// [`AuthError::Store`] on connection failure.
    pub async fn connect(url: &str, config: LoginLimiterConfig) -> Result<Self, AuthError> {
        Self::from_manager(connect_manager(url).await?, config)
    }

    /// Wraps an existing Redis connection manager.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for zero thresholds/durations.
    pub fn from_manager(
        manager: ConnectionManager,
        config: LoginLimiterConfig,
    ) -> Result<Self, AuthError> {
        config.validate()?;
        Ok(Self {
            manager,
            config,
            prefix: DEFAULT_PREFIX.to_owned(),
            check_script: Script::new(LOGIN_CHECK),
            failure_script: Script::new(LOGIN_FAILURE),
        })
    }

    /// Sets the Redis key prefix.
    #[must_use]
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    fn key(&self, account: &str) -> String {
        let normalized = account.trim().to_lowercase();
        let mut input = Vec::with_capacity(LOGIN_KEY_DOMAIN.len() + normalized.len());
        input.extend_from_slice(LOGIN_KEY_DOMAIN);
        input.extend_from_slice(normalized.as_bytes());
        format!("{}:login:{}", self.prefix, sha256_token(&input))
    }

    fn decision(values: &[i64]) -> Result<LoginDecision, AuthError> {
        let allowed = *values
            .first()
            .ok_or_else(|| AuthError::Store("login limiter script returned no state".to_owned()))?;
        if allowed == 1 {
            Ok(LoginDecision::Allowed)
        } else {
            let retry = values.get(1).copied().unwrap_or(1);
            Ok(LoginDecision::Throttled {
                retry_after_secs: u64::try_from(retry).unwrap_or(1).max(1),
            })
        }
    }
}

#[async_trait]
impl LoginThrottle for RedisLoginLimiter {
    async fn check(&self, account: &str) -> Result<LoginDecision, AuthError> {
        let mut conn = self.manager.clone();
        let values: Vec<i64> = self
            .check_script
            .key(self.key(account))
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        Self::decision(&values)
    }

    async fn record_failure(&self, account: &str) -> Result<(), AuthError> {
        let mut conn = self.manager.clone();
        let values: Vec<i64> = self
            .failure_script
            .key(self.key(account))
            .arg(self.config.max_failures)
            .arg(self.config.failure_window.as_secs().max(1))
            .arg(self.config.lockout.as_secs().max(1))
            .arg(
                self.config
                    .failure_window
                    .as_secs()
                    .max(self.config.lockout.as_secs())
                    .saturating_add(1)
                    .max(1),
            )
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        Self::decision(&values).map(|_| ())
    }

    async fn record_success(&self, account: &str) -> Result<(), AuthError> {
        let mut conn = self.manager.clone();
        redis::cmd("DEL")
            .arg(self.key(account))
            .query_async::<i64>(&mut conn)
            .await
            .map_err(store_error)?;
        Ok(())
    }
}

// ---------- Shared single-use MFA challenges ----------

const DEFAULT_MAX_PENDING_MFA_CHALLENGES: usize = 100_000;

const MFA_INSERT: &str = r#"
local now = tonumber(ARGV[1])
local expires = tonumber(ARGV[2])
local max_pending = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])
local value = ARGV[5]
local token = ARGV[6]
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', now)
if redis.call('EXISTS', KEYS[1]) == 1 then
  return 0
end
if redis.call('ZCARD', KEYS[2]) >= max_pending then
  return -1
end
redis.call('SET', KEYS[1], value, 'EX', ttl)
redis.call('ZADD', KEYS[2], expires, token)
return 1
"#;

const MFA_CONSUME: &str = r#"
local value = redis.call('GET', KEYS[1])
redis.call('DEL', KEYS[1])
redis.call('ZREM', KEYS[2], ARGV[1])
return value
"#;

const MFA_PENDING_COUNT: &str = r#"
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[1])
return redis.call('ZCARD', KEYS[1])
"#;

const MFA_PURGE: &str = r#"
local expired = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', ARGV[1])
for _, token in ipairs(expired) do
  redis.call('DEL', ARGV[2] .. ':mfa:' .. token)
end
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[1])
return #expired
"#;

/// Redis-backed [`MfaChallengeStore`] with single-use GET/DEL consumption and
/// a sorted-set expiry index for pending-count capacity checks and cleanup.
///
/// Data keys expire through Redis TTL; the index is pruned on insert/count/
/// purge. Multi-key Lua scripts assume a single Redis primary/shared slot.
#[derive(Clone)]
pub struct RedisMfaChallengeStore {
    manager: ConnectionManager,
    prefix: String,
    max_pending: usize,
    insert_script: Script,
    consume_script: Script,
    count_script: Script,
    purge_script: Script,
}

impl fmt::Debug for RedisMfaChallengeStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisMfaChallengeStore")
            .field("prefix", &self.prefix)
            .field("max_pending", &self.max_pending)
            .finish_non_exhaustive()
    }
}

impl RedisMfaChallengeStore {
    /// Connects to Redis with the default 100,000 pending-challenge cap.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for an invalid URL and
    /// [`AuthError::Store`] when the connection fails.
    pub async fn connect(url: &str) -> Result<Self, AuthError> {
        Ok(Self::from_manager(connect_manager(url).await?))
    }

    /// Wraps an existing Redis connection manager.
    #[must_use]
    pub fn from_manager(manager: ConnectionManager) -> Self {
        Self {
            manager,
            prefix: DEFAULT_PREFIX.to_owned(),
            max_pending: DEFAULT_MAX_PENDING_MFA_CHALLENGES,
            insert_script: Script::new(MFA_INSERT),
            consume_script: Script::new(MFA_CONSUME),
            count_script: Script::new(MFA_PENDING_COUNT),
            purge_script: Script::new(MFA_PURGE),
        }
    }

    /// Sets the Redis key prefix.
    #[must_use]
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    /// Sets the pending-challenge capacity; inserts at or above the limit fail
    /// closed with [`AuthError::Mfa`].
    #[must_use]
    pub fn with_max_pending(mut self, max_pending: usize) -> Self {
        self.max_pending = max_pending;
        self
    }

    fn data_key(&self, token_hash: &str) -> (String, String) {
        let hashed = sha256_token(token_hash.as_bytes());
        (format!("{}:mfa:{}", self.prefix, hashed), hashed)
    }

    fn index_key(&self) -> String {
        format!("{}:mfa:index", self.prefix)
    }

    /// Deletes expired pending challenges now.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] on Redis failure.
    pub async fn purge_expired(&self) -> Result<usize, AuthError> {
        self.purge_expired_at(now_secs()).await
    }
}

#[async_trait]
impl MfaChallengeStore for RedisMfaChallengeStore {
    async fn insert(
        &self,
        token_hash: &str,
        challenge: MfaChallenge,
        now_secs: u64,
    ) -> Result<(), AuthError> {
        let encoded = serde_json::to_string(&challenge)
            .map_err(|error| AuthError::Store(format!("MFA challenge encode failed: {error}")))?;
        let ttl = challenge.expires_at.saturating_sub(now_secs).max(1);
        let (data_key, hashed) = self.data_key(token_hash);
        let mut conn = self.manager.clone();
        let result: i64 = self
            .insert_script
            .key(data_key)
            .key(self.index_key())
            .arg(now_secs)
            .arg(challenge.expires_at)
            .arg(self.max_pending)
            .arg(ttl)
            .arg(encoded)
            .arg(hashed)
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        match result {
            1 => Ok(()),
            0 => Err(AuthError::Store(
                "MFA challenge token hash already exists".to_owned(),
            )),
            -1 => Err(AuthError::Mfa(
                "too many pending MFA challenges; retry later".to_owned(),
            )),
            _ => Err(AuthError::Store(
                "MFA challenge insert script returned an invalid status".to_owned(),
            )),
        }
    }

    async fn consume(
        &self,
        token_hash: &str,
        now_secs: u64,
    ) -> Result<Option<MfaChallenge>, AuthError> {
        let (data_key, hashed) = self.data_key(token_hash);
        let mut conn = self.manager.clone();
        let value: Option<String> = self
            .consume_script
            .key(data_key)
            .key(self.index_key())
            .arg(hashed)
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        let Some(value) = value else {
            return Ok(None);
        };
        let challenge: MfaChallenge = serde_json::from_str(&value)
            .map_err(|error| AuthError::Store(format!("MFA challenge decode failed: {error}")))?;
        if challenge.expires_at <= now_secs {
            return Ok(None);
        }
        Ok(Some(challenge))
    }

    async fn pending_count(&self, now_secs: u64) -> Result<usize, AuthError> {
        let mut conn = self.manager.clone();
        let count: i64 = self
            .count_script
            .key(self.index_key())
            .arg(now_secs)
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        Ok(usize::try_from(count).unwrap_or(0))
    }

    async fn purge_expired_at(&self, now_secs: u64) -> Result<usize, AuthError> {
        let mut conn = self.manager.clone();
        let removed: i64 = self
            .purge_script
            .key(self.index_key())
            .arg(now_secs)
            .arg(&self.prefix)
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        Ok(usize::try_from(removed).unwrap_or(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session_record(id: &str) -> SessionRecord {
        SessionRecord {
            id: id.to_owned(),
            subject: "user-1".to_owned(),
            roles: vec!["member".to_owned()],
            scopes: vec!["todos:read".to_owned()],
            created_at: 1_700_000_000,
            last_seen_at: 1_700_000_000,
            idle_expires_at: 1_700_001_800,
            absolute_expires_at: 1_700_043_200,
            csrf_hash: "csrf-hash".to_owned(),
        }
    }

    fn refresh_record(token_hash: &str, family_id: &str, session_id: &str) -> RefreshTokenRecord {
        RefreshTokenRecord {
            token_hash: token_hash.to_owned(),
            family_id: family_id.to_owned(),
            subject: "user-1".to_owned(),
            roles: Vec::new(),
            scopes: vec!["todos:read".to_owned()],
            created_at: 1_700_000_000,
            expires_at: 1_700_003_600,
            consumed_at: None,
            replaced_by: None,
            revoked_at: None,
            session_id: Some(session_id.to_owned()),
        }
    }

    fn api_key_record(id: &str) -> ApiKeyRecord {
        ApiKeyRecord {
            id: id.to_owned(),
            key_hash: "hash".to_owned(),
            subject: "service-1".to_owned(),
            roles: vec!["viewer".to_owned()],
            scopes: vec!["todos:read".to_owned()],
            created_at: 1_700_000_000,
            expires_at: None,
        }
    }

    #[tokio::test]
    #[ignore = "requires REDIS_URL pointing at a disposable Redis server"]
    async fn redis_stores_roundtrip_and_atomic_operations() {
        let url = std::env::var("REDIS_URL").expect("REDIS_URL must be set for this test");
        let prefix = format!(
            "sefir:test:{}:{}",
            std::process::id(),
            crate::crypto::random_hex(4).expect("prefix")
        );

        // Sessions
        let sessions = RedisSessionStore::connect(&url)
            .await
            .expect("connect sessions")
            .with_prefix(&prefix);
        sessions
            .insert("hash-1", session_record("session-1"))
            .await
            .expect("insert session");
        assert!(
            sessions
                .insert("hash-1", session_record("session-x"))
                .await
                .is_err()
        );
        let loaded = sessions.get("hash-1").await.expect("get").expect("session");
        assert_eq!(loaded.id, "session-1");
        assert_eq!(loaded.roles, vec!["member".to_owned()]);
        sessions
            .touch("hash-1", 1_700_000_050, 1_700_001_850)
            .await
            .expect("touch");
        let touched = sessions.get("hash-1").await.expect("get").expect("session");
        assert_eq!(touched.last_seen_at, 1_700_000_050);
        assert_eq!(touched.idle_expires_at, 1_700_001_850);
        assert_eq!(touched.roles, vec!["member".to_owned()]);
        assert_eq!(sessions.list().await.expect("list").len(), 1);
        assert!(
            sessions
                .delete_by_id("session-1")
                .await
                .expect("delete by id")
        );
        assert!(sessions.get("hash-1").await.expect("get").is_none());
        assert!(!sessions.delete("hash-1").await.expect("delete missing"));
        let mut old_session = session_record("session-old");
        old_session.created_at = 1_600_000_000;
        old_session.idle_expires_at = 1_600_000_100;
        old_session.absolute_expires_at = 1_600_000_200;
        sessions
            .insert("hash-old", old_session)
            .await
            .expect("insert old session");
        assert_eq!(
            sessions
                .purge_expired_at(1_700_000_000)
                .await
                .expect("purge sessions"),
            1
        );
        assert!(sessions.get("hash-old").await.expect("get").is_none());
        assert!(sessions.list().await.expect("list").is_empty());

        // Refresh tokens
        let refresh = RedisRefreshTokenStore::connect(&url)
            .await
            .expect("connect refresh")
            .with_prefix(&prefix);
        refresh
            .insert(refresh_record("token-a", "family-1", "session-a"))
            .await
            .expect("insert refresh");
        refresh
            .insert(refresh_record("token-b", "family-1", "session-b"))
            .await
            .expect("insert refresh");
        assert!(
            refresh
                .consume("token-a", 1_700_000_030, "token-b")
                .await
                .expect("consume")
        );
        assert!(
            !refresh
                .consume("token-a", 1_700_000_040, "token-b")
                .await
                .expect("consume replay")
        );
        let consumed = refresh.get("token-a").await.expect("get").expect("record");
        assert_eq!(consumed.consumed_at, Some(1_700_000_030));
        assert_eq!(consumed.replaced_by.as_deref(), Some("token-b"));
        assert!(consumed.roles.is_empty());
        assert_eq!(consumed.scopes, vec!["todos:read".to_owned()]);
        let family_sessions = refresh
            .family_session_ids("family-1")
            .await
            .expect("family sessions");
        assert_eq!(
            family_sessions,
            vec!["session-a".to_owned(), "session-b".to_owned()]
        );
        assert_eq!(
            refresh
                .revoke_family("family-1", 1_700_000_060)
                .await
                .expect("revoke family"),
            2
        );
        let revoked = refresh.get("token-b").await.expect("get").expect("record");
        assert_eq!(revoked.revoked_at, Some(1_700_000_060));
        assert_eq!(refresh.list().await.expect("list").len(), 2);
        assert!(
            !refresh
                .revoke("token-b", 1_700_000_070)
                .await
                .expect("revoke")
        );
        assert!(
            !refresh
                .revoke("missing", 1_700_000_070)
                .await
                .expect("revoke missing")
        );
        let mut old_refresh = refresh_record("token-old", "family-old", "session-old");
        old_refresh.expires_at = 1_600_000_100;
        refresh
            .insert(old_refresh)
            .await
            .expect("insert old refresh");
        assert_eq!(
            refresh
                .purge_expired_at(1_700_000_000)
                .await
                .expect("purge refresh"),
            1
        );
        assert!(refresh.get("token-old").await.expect("get").is_none());
        assert!(
            refresh
                .family_session_ids("family-old")
                .await
                .expect("old family sessions")
                .is_empty()
        );
        assert_eq!(refresh.list().await.expect("list").len(), 2);

        // API keys
        let keys = RedisApiKeyStore::connect(&url)
            .await
            .expect("connect keys")
            .with_prefix(&prefix);
        keys.insert(api_key_record("key-1"))
            .await
            .expect("insert key");
        assert!(keys.insert(api_key_record("key-1")).await.is_err());
        let loaded = keys.get("key-1").await.expect("get").expect("key");
        assert_eq!(loaded.subject, "service-1");
        assert_eq!(keys.list().await.expect("list").len(), 1);
        assert!(keys.delete("key-1").await.expect("delete"));
        assert!(!keys.delete("key-1").await.expect("delete missing"));
        assert!(keys.list().await.expect("list").is_empty());
        let mut old_key = api_key_record("key-old");
        old_key.expires_at = Some(1_600_000_100);
        keys.insert(old_key).await.expect("insert old key");
        assert_eq!(
            keys.purge_expired_at(1_700_000_000)
                .await
                .expect("purge keys"),
            1
        );
        assert!(keys.get("key-old").await.expect("get").is_none());
        assert!(keys.list().await.expect("list").is_empty());
    }

    #[tokio::test]
    #[ignore = "requires REDIS_URL pointing at a disposable Redis server"]
    async fn redis_shared_recent_auth_and_login_limiter_work_across_clients() {
        let url = std::env::var("REDIS_URL").expect("REDIS_URL must be set for this test");
        let prefix = format!(
            "sefir:test:{}:{}",
            std::process::id(),
            crate::crypto::random_hex(4).expect("prefix")
        );

        let recent = RedisRecentAuth::connect(&url, Duration::from_secs(60))
            .await
            .expect("connect recent")
            .with_prefix(&prefix);
        let other_client = RedisRecentAuth::connect(&url, Duration::from_secs(60))
            .await
            .expect("connect recent second")
            .with_prefix(&prefix);
        let start = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        assert!(
            !other_client
                .is_fresh_at("session-r", start)
                .await
                .expect("fresh")
        );
        assert_eq!(
            recent.mark_at("session-r", start).await.expect("mark"),
            1_700_000_060
        );
        assert!(
            other_client
                .is_fresh_at("session-r", start + Duration::from_secs(30))
                .await
                .expect("fresh")
        );
        assert!(
            !other_client
                .is_fresh_at("session-r", start + Duration::from_secs(60))
                .await
                .expect("fresh expired")
        );
        RecentAuthStore::revoke(&recent, "session-r")
            .await
            .expect("revoke");
        assert!(
            !other_client
                .is_fresh_at("session-r", start + Duration::from_secs(1))
                .await
                .expect("fresh revoked")
        );
        assert!(recent.mark_at("", start).await.is_err());
        assert!(!recent.is_fresh_at("", start).await.expect("empty id"));

        let config = LoginLimiterConfig {
            max_failures: 2,
            failure_window: Duration::from_secs(5),
            lockout: Duration::from_secs(1),
        };
        let limiter = RedisLoginLimiter::connect(&url, config)
            .await
            .expect("connect limiter")
            .with_prefix(&prefix);
        let other_limiter = RedisLoginLimiter::connect(&url, config)
            .await
            .expect("connect limiter second")
            .with_prefix(&prefix);

        assert_eq!(
            limiter.check("Alice").await.expect("check"),
            LoginDecision::Allowed
        );
        limiter
            .record_failure(" alice ")
            .await
            .expect("failure one");
        other_limiter
            .record_failure("ALICE")
            .await
            .expect("failure two");
        assert!(matches!(
            limiter.check("alice").await.expect("check locked"),
            LoginDecision::Throttled { retry_after_secs } if (1..=1).contains(&retry_after_secs)
        ));
        assert_eq!(
            other_limiter.check("bob").await.expect("other account"),
            LoginDecision::Allowed
        );
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        assert_eq!(
            other_limiter.check("alice").await.expect("lockout expired"),
            LoginDecision::Allowed
        );
        limiter.record_failure("alice").await.expect("failure");
        limiter
            .record_success("alice")
            .await
            .expect("success clears");
        limiter
            .record_failure("alice")
            .await
            .expect("failure after clear");
        assert_eq!(
            limiter.check("alice").await.expect("still allowed"),
            LoginDecision::Allowed
        );
        assert!(
            RedisLoginLimiter::connect(
                &url,
                LoginLimiterConfig {
                    max_failures: 0,
                    ..config
                }
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    #[ignore = "requires REDIS_URL pointing at a disposable Redis server"]
    async fn redis_mfa_challenge_store_is_atomic_and_capacity_bounded() {
        let url = std::env::var("REDIS_URL").expect("REDIS_URL must be set for this test");
        let prefix = format!(
            "sefir:test:{}:{}:mfa",
            std::process::id(),
            crate::crypto::random_hex(4).expect("prefix")
        );
        let store = RedisMfaChallengeStore::connect(&url)
            .await
            .expect("connect")
            .with_prefix(&prefix)
            .with_max_pending(2);
        let other = RedisMfaChallengeStore::connect(&url)
            .await
            .expect("connect second")
            .with_prefix(&prefix)
            .with_max_pending(2);
        let now = 1_700_000_000;
        let challenge = |subject: &str, expires_at: u64| MfaChallenge {
            subject: subject.to_owned(),
            roles: vec!["member".to_owned()],
            expires_at,
        };
        store
            .insert("hash-1", challenge("user-1", now + 60), now)
            .await
            .expect("insert one");
        other
            .insert("hash-2", challenge("user-2", now + 60), now)
            .await
            .expect("insert two");
        assert!(matches!(
            store
                .insert("hash-3", challenge("user-3", now + 60), now)
                .await,
            Err(AuthError::Mfa(_))
        ));
        assert!(matches!(
            store
                .insert("hash-1", challenge("dup", now + 60), now)
                .await,
            Err(AuthError::Store(_))
        ));
        assert_eq!(other.pending_count(now).await.expect("count"), 2);

        let (first, second) = tokio::join!(
            store.consume("hash-1", now + 1),
            other.consume("hash-1", now + 1)
        );
        let winners = [first.expect("consume one"), second.expect("consume two")];
        assert_eq!(winners.iter().filter(|entry| entry.is_some()).count(), 1);
        assert_eq!(
            store.consume("hash-1", now + 2).await.expect("replay"),
            None
        );
        assert_eq!(
            other
                .consume("hash-2", now + 60)
                .await
                .expect("expired boundary"),
            None
        );
        assert_eq!(store.pending_count(now).await.expect("count"), 0);

        store
            .insert("old", challenge("old", now), now.saturating_sub(10))
            .await
            .expect("insert expired");
        assert_eq!(store.purge_expired_at(now).await.expect("purge expired"), 1);
        assert_eq!(store.consume("old", now).await.expect("purged"), None);
    }
}
