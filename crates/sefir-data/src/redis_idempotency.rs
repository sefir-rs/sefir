//! Redis-backed shared [`IdempotencyStore`] for multi-instance deployments.
//!
//! Each idempotency scope is stored as a single Redis hash with a TTL and is
//! mutated by atomic Lua scripts (`begin`, `complete`, `release`), so racing
//! instances cannot both reserve the same key. Keys are SHA-256 hashed before
//! use to keep Redis key names fixed-length and free of caller-controlled
//! punctuation. Response bodies are encoded as base64 JSON and bounded by
//! [`RedisIdempotencyStore::with_max_response_bytes`].
//!
//! Multi-key operations are avoided: every script touches exactly one key, so
//! the store works with Redis Cluster as well as a single primary.

use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use redis::Script;
use redis::aio::ConnectionManager;
use sha2::{Digest, Sha256};

use crate::error::{DataError, DataResult};
use crate::idempotency::{
    IdempotencyBegin, IdempotencyStore, StoredResponse, decode_stored_response,
    encode_stored_response,
};

const DEFAULT_PREFIX: &str = "sefir:data";
const DEFAULT_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

const IDEMPOTENCY_BEGIN: &str = r#"
local key = KEYS[1]
local fingerprint = ARGV[1]
local ttl_ms = tonumber(ARGV[2])
local existing = redis.call('HMGET', key, 'fingerprint', 'state', 'response')
if existing[1] then
  if existing[1] ~= fingerprint then
    return {'conflict'}
  end
  if existing[2] == 'inflight' then
    return {'conflict'}
  end
  if existing[2] == 'complete' and existing[3] then
    return {'replay', existing[3]}
  end
  return {'conflict'}
end
redis.call('HSET', key, 'fingerprint', fingerprint, 'state', 'inflight', 'ttl_ms', ARGV[2])
redis.call('PEXPIRE', key, ttl_ms)
return {'new'}
"#;

const IDEMPOTENCY_COMPLETE: &str = r#"
if redis.call('EXISTS', KEYS[1]) == 0 then
  return 0
end
if redis.call('HGET', KEYS[1], 'state') ~= 'inflight' then
  return 0
end
redis.call('HSET', KEYS[1], 'state', 'complete', 'response', ARGV[1])
local ttl = tonumber(redis.call('HGET', KEYS[1], 'ttl_ms')) or 86400000
redis.call('PEXPIRE', KEYS[1], ttl)
return 1
"#;

const IDEMPOTENCY_RELEASE: &str = r#"
if redis.call('HGET', KEYS[1], 'state') == 'inflight' then
  return redis.call('DEL', KEYS[1])
end
return 0
"#;

fn store_error(error: redis::RedisError) -> DataError {
    DataError::Store(format!("Redis idempotency store error: {error}"))
}

async fn connect_manager(url: &str) -> DataResult<ConnectionManager> {
    let client = redis::Client::open(url)
        .map_err(|error| DataError::Config(format!("invalid Redis URL: {error}")))?;
    ConnectionManager::new(client)
        .await
        .map_err(|error| DataError::Store(format!("Redis connection failed: {error}")))
}

/// Redis-backed shared idempotency store.
#[derive(Clone)]
pub struct RedisIdempotencyStore {
    manager: ConnectionManager,
    prefix: String,
    max_response_bytes: usize,
    begin_script: Script,
    complete_script: Script,
    release_script: Script,
}

impl fmt::Debug for RedisIdempotencyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisIdempotencyStore")
            .field("prefix", &self.prefix)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish_non_exhaustive()
    }
}

impl RedisIdempotencyStore {
    /// Connects to Redis and returns a store using the default key prefix.
    ///
    /// # Errors
    ///
    /// Returns [`DataError::Config`] for an invalid URL and
    /// [`DataError::Store`] when the connection fails.
    pub async fn connect(url: &str) -> DataResult<Self> {
        Ok(Self::from_manager(connect_manager(url).await?))
    }

    /// Wraps an existing Redis connection manager.
    #[must_use]
    pub fn from_manager(manager: ConnectionManager) -> Self {
        Self {
            manager,
            prefix: DEFAULT_PREFIX.to_owned(),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            begin_script: Script::new(IDEMPOTENCY_BEGIN),
            complete_script: Script::new(IDEMPOTENCY_COMPLETE),
            release_script: Script::new(IDEMPOTENCY_RELEASE),
        }
    }

    /// Sets the Redis key prefix (defaults to `sefir:data`).
    #[must_use]
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    /// Sets the maximum encoded response size accepted by [`Self::complete`].
    ///
    /// The check uses the in-memory response size (body plus header names and
    /// values) before base64/JSON encoding, matching the middleware's
    /// `max_response_bytes`.
    #[must_use]
    pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes;
        self
    }

    fn redis_key(&self, key: &str) -> String {
        let digest = Sha256::digest(key.as_bytes());
        format!(
            "{}:idempotency:{}",
            self.prefix,
            URL_SAFE_NO_PAD.encode(digest)
        )
    }

    fn ttl_millis(ttl: Duration) -> u64 {
        u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX).max(1)
    }

    fn response_bytes(response: &StoredResponse) -> usize {
        response
            .body
            .len()
            .saturating_add(
                response
                    .headers
                    .iter()
                    .map(|(name, value)| name.len().saturating_add(value.len()))
                    .sum::<usize>(),
            )
            .saturating_add(64)
    }
}

#[async_trait]
impl IdempotencyStore for RedisIdempotencyStore {
    async fn begin(
        &self,
        key: &str,
        fingerprint: &str,
        ttl: Duration,
    ) -> DataResult<IdempotencyBegin> {
        let mut conn = self.manager.clone();
        let result: Vec<String> = self
            .begin_script
            .key(self.redis_key(key))
            .arg(fingerprint)
            .arg(Self::ttl_millis(ttl).to_string())
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        match result.first().map(String::as_str) {
            Some("new") => Ok(IdempotencyBegin::New),
            Some("conflict") => Ok(IdempotencyBegin::Conflict),
            Some("replay") => {
                let payload = result.get(1).ok_or_else(|| {
                    DataError::Store("Redis idempotency replay payload is missing".to_owned())
                })?;
                Ok(IdempotencyBegin::Replay(decode_stored_response(payload)?))
            }
            _ => Err(DataError::Store(
                "Redis idempotency begin script returned an invalid response".to_owned(),
            )),
        }
    }

    async fn complete(&self, key: &str, response: StoredResponse) -> DataResult<()> {
        if Self::response_bytes(&response) > self.max_response_bytes {
            return Err(DataError::Store(
                "idempotency response exceeds the configured Redis store byte limit".to_owned(),
            ));
        }
        let encoded = encode_stored_response(&response)?;
        let mut conn = self.manager.clone();
        let _: i64 = self
            .complete_script
            .key(self.redis_key(key))
            .arg(encoded)
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        Ok(())
    }

    async fn release(&self, key: &str) -> DataResult<()> {
        let mut conn = self.manager.clone();
        let _: i64 = self
            .release_script
            .key(self.redis_key(key))
            .invoke_async(&mut conn)
            .await
            .map_err(store_error)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires REDIS_URL pointing at a disposable Redis server"]
    async fn redis_idempotency_store_is_atomic_and_expires() {
        let url = std::env::var("REDIS_URL").expect("REDIS_URL must be set for this test");
        let prefix = format!("sefir:test:idem:{}", std::process::id());
        let store = RedisIdempotencyStore::connect(&url)
            .await
            .expect("connect")
            .with_prefix(&prefix);
        let other = RedisIdempotencyStore::connect(&url)
            .await
            .expect("connect second")
            .with_prefix(&prefix);
        let key = format!("scope-{}", uuid::Uuid::new_v4());

        assert!(matches!(
            store
                .begin(&key, "fp-1", Duration::from_secs(30))
                .await
                .expect("begin"),
            IdempotencyBegin::New
        ));
        assert!(matches!(
            other
                .begin(&key, "fp-1", Duration::from_secs(30))
                .await
                .expect("in-flight race"),
            IdempotencyBegin::Conflict
        ));
        assert!(matches!(
            other
                .begin(&key, "fp-2", Duration::from_secs(30))
                .await
                .expect("fingerprint conflict"),
            IdempotencyBegin::Conflict
        ));
        store.release(&key).await.expect("release");
        assert!(matches!(
            other
                .begin(&key, "fp-1", Duration::from_secs(30))
                .await
                .expect("retry after release"),
            IdempotencyBegin::New
        ));
        let response = StoredResponse {
            status: 201,
            headers: vec![("content-type".to_owned(), b"application/json".to_vec())],
            body: br#"{"id":"abc"}"#.to_vec(),
        };
        store
            .complete(&key, response.clone())
            .await
            .expect("complete");
        match other
            .begin(&key, "fp-1", Duration::from_secs(30))
            .await
            .expect("replay")
        {
            IdempotencyBegin::Replay(stored) => {
                assert_eq!(stored.status, 201);
                assert_eq!(stored.headers, response.headers);
                assert_eq!(stored.body, response.body);
            }
            other => panic!("expected replay, got {other:?}"),
        }
        assert!(matches!(
            other
                .begin(&key, "fp-2", Duration::from_secs(30))
                .await
                .expect("fingerprint mismatch"),
            IdempotencyBegin::Conflict
        ));
        // Releasing a completed key must not delete the replay record.
        store.release(&key).await.expect("release complete");
        assert!(matches!(
            store
                .begin(&key, "fp-1", Duration::from_secs(30))
                .await
                .expect("still complete"),
            IdempotencyBegin::Replay(_)
        ));

        let expiring = format!("expire-{}", uuid::Uuid::new_v4());
        assert!(matches!(
            store
                .begin(&expiring, "fp", Duration::from_millis(120))
                .await
                .expect("begin expiring"),
            IdempotencyBegin::New
        ));
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert!(matches!(
            store
                .begin(&expiring, "fp", Duration::from_secs(30))
                .await
                .expect("expired key can be reserved"),
            IdempotencyBegin::New
        ));

        let limited = store.with_max_response_bytes(8);
        let oversize = format!("oversize-{}", uuid::Uuid::new_v4());
        limited
            .begin(&oversize, "fp", Duration::from_secs(30))
            .await
            .expect("begin oversize");
        assert!(limited.complete(&oversize, response).await.is_err());
    }
}
