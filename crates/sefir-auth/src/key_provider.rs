//! Secret-key provider abstraction and in-memory versioned key ring.
//!
//! Applications that load encryption/HMAC keys from a secret manager or KMS can
//! implement [`SecretKeyProvider`] directly. The built-in
//! [`InMemoryKeyProvider`] is useful for tests, configuration-loaded keys, and
//! the built-in TOTP key-rotation helper. Key material is wrapped in
//! [`Secret`] so `Debug`/`Serialize` redact it.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sefir_core::Secret;
use serde_json::Value;

use crate::error::AuthError;

/// Active key version and redacted material returned by a provider.
#[derive(Clone)]
pub struct VersionedKey {
    version: u32,
    material: Secret<Vec<u8>>,
}

impl fmt::Debug for VersionedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VersionedKey")
            .field("version", &self.version)
            .field("material", &"[REDACTED]")
            .finish()
    }
}

impl VersionedKey {
    /// Returns the positive key version.
    #[must_use]
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Returns the wrapped key bytes.
    #[must_use]
    pub fn material(&self) -> &Secret<Vec<u8>> {
        &self.material
    }
}

/// Source of versioned symmetric keys for a named purpose.
///
/// Implementations may call a KMS/secret manager, read a mounted key file, or
/// return preloaded keys. `key` must return `Ok(None)` for an unknown version;
/// `active_key` returns the version used for new encryptions/signatures. Both
/// should fail closed with [`AuthError::Store`] on backend errors.
pub trait SecretKeyProvider: Send + Sync {
    /// Returns the active key version and material for `purpose`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] when no active key is configured or
    /// [`AuthError::Store`] when the backend fails.
    fn active_key(&self, purpose: &str) -> Result<VersionedKey, AuthError>;

    /// Returns the key material for `purpose` at `version`, or `None` when
    /// that version is not available.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Store`] when the backend fails.
    fn key(&self, purpose: &str, version: u32) -> Result<Option<Secret<Vec<u8>>>, AuthError>;
}

/// In-memory [`SecretKeyProvider`] holding explicit `(purpose, version)` keys.
///
/// Key material is cloned into [`Secret`] values and redacted from `Debug`.
/// Use [`InMemoryKeyProvider::with_key`] to load keys and
/// [`InMemoryKeyProvider::activate`] to choose the active version per purpose.
#[derive(Clone, Default)]
pub struct InMemoryKeyProvider {
    keys: HashMap<(String, u32), Secret<Vec<u8>>>,
    active: HashMap<String, u32>,
}

impl fmt::Debug for InMemoryKeyProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryKeyProvider")
            .field("key_count", &self.keys.len())
            .field("active", &self.active)
            .finish_non_exhaustive()
    }
}

impl InMemoryKeyProvider {
    /// Creates an empty provider.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds key material for `(purpose, version)`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for an empty/overlong purpose, version 0,
    /// empty or overlong material, or a duplicate `(purpose, version)` entry.
    pub fn with_key(
        mut self,
        purpose: impl Into<String>,
        version: u32,
        material: Secret<Vec<u8>>,
    ) -> Result<Self, AuthError> {
        let purpose = purpose.into();
        if purpose.is_empty() || purpose.len() > 128 {
            return Err(AuthError::Config(
                "key purpose must be 1..=128 bytes".to_owned(),
            ));
        }
        if version == 0 {
            return Err(AuthError::Config(
                "key version must be at least 1".to_owned(),
            ));
        }
        if material.expose_secret().is_empty() || material.expose_secret().len() > 4096 {
            return Err(AuthError::Config(
                "key material must be 1..=4096 bytes".to_owned(),
            ));
        }
        let key = (purpose, version);
        if self.keys.contains_key(&key) {
            return Err(AuthError::Config(format!(
                "key version {version} is already registered for this purpose"
            )));
        }
        self.keys.insert(key, material);
        Ok(self)
    }

    /// Selects the active version for `purpose`; the key must already be loaded.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] when the key is not loaded.
    pub fn activate(mut self, purpose: impl Into<String>, version: u32) -> Result<Self, AuthError> {
        let purpose = purpose.into();
        if !self.keys.contains_key(&(purpose.clone(), version)) {
            return Err(AuthError::Config(format!(
                "cannot activate unloaded key version {version}"
            )));
        }
        self.active.insert(purpose, version);
        Ok(self)
    }

    /// Returns the active version for `purpose`, if configured.
    #[must_use]
    pub fn active_version(&self, purpose: &str) -> Option<u32> {
        self.active.get(purpose).copied()
    }
}

impl SecretKeyProvider for InMemoryKeyProvider {
    fn active_key(&self, purpose: &str) -> Result<VersionedKey, AuthError> {
        let version = self.active.get(purpose).copied().ok_or_else(|| {
            AuthError::Config("secret key provider has no active key for this purpose".to_owned())
        })?;
        let material = self
            .keys
            .get(&(purpose.to_owned(), version))
            .cloned()
            .ok_or_else(|| AuthError::Store("active secret key material is missing".to_owned()))?;
        Ok(VersionedKey { version, material })
    }

    fn key(&self, purpose: &str, version: u32) -> Result<Option<Secret<Vec<u8>>>, AuthError> {
        Ok(self.keys.get(&(purpose.to_owned(), version)).cloned())
    }
}

/// File/mounted-JSON backed [`SecretKeyProvider`] for secret-manager sidecars
/// (Vault Agent, Kubernetes secrets, SOPS, cloud secret CSI) with explicit key
/// versions and atomic reload.
///
/// JSON format:
/// ```json
/// {"purposes":{"totp-secret":{"active":2,"keys":{"1":"<base64url>","2":"<base64url>"}}}}
/// ```
/// Keys are decoded from base64url (no padding) and held as [`Secret<Vec<u8>>`].
/// `reload` reparses the file and swaps the whole map only after validation
/// succeeds; on any error the previous keys remain active. Applications using a
/// cloud KMS SDK can implement [`SecretKeyProvider`] directly instead.
#[derive(Debug)]
pub struct FileSecretKeyProvider {
    path: PathBuf,
    state: RwLock<KeyRing>,
}

#[derive(Debug, Default)]
struct KeyRing {
    keys: HashMap<(String, u32), Secret<Vec<u8>>>,
    active: HashMap<String, u32>,
}

impl FileSecretKeyProvider {
    /// Loads a key ring JSON document from `path`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for unreadable/invalid JSON or invalid
    /// purpose/version/base64 key material.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, AuthError> {
        let path = path.into();
        let state = Self::read_ring(&path)?;
        Ok(Self {
            path,
            state: RwLock::new(state),
        })
    }

    /// Loads a key ring from an inline JSON string (for example a secret
    /// manager value injected into the process). `reload` is unavailable until
    /// a path is configured; use [`Self::open`] for file-backed reloads.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for invalid JSON or key material.
    pub fn from_json(json: &str) -> Result<Self, AuthError> {
        let state = parse_key_ring(json)?;
        Ok(Self {
            path: PathBuf::new(),
            state: RwLock::new(state),
        })
    }

    /// Re-reads the file and atomically replaces the active key ring.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] when no path is configured or the new
    /// document is invalid; the previous keys remain in place on error.
    pub fn reload(&self) -> Result<(), AuthError> {
        if self.path.as_os_str().is_empty() {
            return Err(AuthError::Config(
                "key provider has no file path to reload".to_owned(),
            ));
        }
        let next = Self::read_ring(&self.path)?;
        *self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next;
        Ok(())
    }

    /// Returns the active version for `purpose`, if configured.
    #[must_use]
    pub fn active_version(&self, purpose: &str) -> Option<u32> {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active
            .get(purpose)
            .copied()
    }

    fn read_ring(path: &Path) -> Result<KeyRing, AuthError> {
        let contents = std::fs::read_to_string(path).map_err(|error| {
            AuthError::Config(format!("could not read key provider file: {error}"))
        })?;
        parse_key_ring(&contents)
    }
}

fn parse_key_ring(json: &str) -> Result<KeyRing, AuthError> {
    let document: Value = serde_json::from_str(json)
        .map_err(|error| AuthError::Config(format!("key provider JSON is invalid: {error}")))?;
    let purposes = document
        .get("purposes")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            AuthError::Config("key provider JSON must contain `purposes` object".to_owned())
        })?;
    let mut ring = KeyRing::default();
    for (purpose, config) in purposes {
        if purpose.is_empty() || purpose.len() > 128 {
            return Err(AuthError::Config(
                "key purpose must be 1..=128 bytes".to_owned(),
            ));
        }
        let keys = config
            .get("keys")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                AuthError::Config(format!("purpose `{purpose}` must contain `keys` object"))
            })?;
        for (version_text, encoded) in keys {
            let version = version_text.parse::<u32>().map_err(|_| {
                AuthError::Config(format!(
                    "purpose `{purpose}` has an invalid key version `{version_text}`"
                ))
            })?;
            if version == 0 {
                return Err(AuthError::Config(
                    "key version must be at least 1".to_owned(),
                ));
            }
            let encoded = encoded.as_str().ok_or_else(|| {
                AuthError::Config(format!(
                    "purpose `{purpose}` key {version} must be a base64url string"
                ))
            })?;
            let material = URL_SAFE_NO_PAD.decode(encoded.trim()).map_err(|_| {
                AuthError::Config(format!(
                    "purpose `{purpose}` key {version} is not valid base64url"
                ))
            })?;
            if material.is_empty() || material.len() > 4096 {
                return Err(AuthError::Config(
                    "key material must be 1..=4096 bytes".to_owned(),
                ));
            }
            ring.keys
                .insert((purpose.clone(), version), Secret::new(material));
        }
        let active = config
            .get("active")
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
            .ok_or_else(|| {
                AuthError::Config(format!("purpose `{purpose}` requires an `active` version"))
            })?;
        if !ring.keys.contains_key(&(purpose.clone(), active)) {
            return Err(AuthError::Config(format!(
                "purpose `{purpose}` active version {active} is not present in `keys`"
            )));
        }
        ring.active.insert(purpose.clone(), active);
    }
    if ring.active.is_empty() {
        return Err(AuthError::Config(
            "key provider JSON must define at least one purpose".to_owned(),
        ));
    }
    Ok(ring)
}

impl SecretKeyProvider for FileSecretKeyProvider {
    fn active_key(&self, purpose: &str) -> Result<VersionedKey, AuthError> {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let version = state.active.get(purpose).copied().ok_or_else(|| {
            AuthError::Config("secret key provider has no active key for this purpose".to_owned())
        })?;
        let material = state
            .keys
            .get(&(purpose.to_owned(), version))
            .cloned()
            .ok_or_else(|| AuthError::Config("active secret key material is missing".to_owned()))?;
        Ok(VersionedKey { version, material })
    }

    fn key(&self, purpose: &str, version: u32) -> Result<Option<Secret<Vec<u8>>>, AuthError> {
        Ok(self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys
            .get(&(purpose.to_owned(), version))
            .cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_versioned_redacted_and_validated() {
        let provider = InMemoryKeyProvider::new()
            .with_key("totp", 1, Secret::new(vec![1_u8; 32]))
            .expect("key one")
            .with_key("totp", 2, Secret::new(vec![2_u8; 32]))
            .expect("key two")
            .activate("totp", 2)
            .expect("activate");
        let active = provider.active_key("totp").expect("active");
        assert_eq!(active.version(), 2);
        assert_eq!(active.material().expose_secret(), &vec![2_u8; 32]);
        let debug = format!("{active:?} {provider:?}");
        assert!(debug.contains("REDACTED"));
        assert!(!debug.contains("[2, 2"));
        assert_eq!(
            provider.key("totp", 1).expect("key one").expect("present"),
            Secret::new(vec![1_u8; 32])
        );
        assert!(provider.key("totp", 99).expect("missing").is_none());
        assert!(provider.active_key("missing").is_err());

        assert!(
            InMemoryKeyProvider::new()
                .with_key("", 1, Secret::new(vec![1]))
                .is_err()
        );
        assert!(
            InMemoryKeyProvider::new()
                .with_key("p", 0, Secret::new(vec![1]))
                .is_err()
        );
        assert!(
            InMemoryKeyProvider::new()
                .with_key("p", 1, Secret::new(Vec::new()))
                .is_err()
        );
        let dup = InMemoryKeyProvider::new()
            .with_key("p", 1, Secret::new(vec![1]))
            .expect("key");
        assert!(dup.with_key("p", 1, Secret::new(vec![2])).is_err());
        let unloaded = InMemoryKeyProvider::new()
            .with_key("p", 1, Secret::new(vec![1]))
            .expect("key");
        assert!(unloaded.activate("p", 2).is_err());
    }

    #[test]
    fn file_provider_loads_validates_and_reloads_atomically() {
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let one = URL_SAFE_NO_PAD.encode([1_u8; 32]);
        let two = URL_SAFE_NO_PAD.encode([2_u8; 32]);
        let json = format!(
            r#"{{"purposes":{{"totp-secret":{{"active":2,"keys":{{"1":"{one}","2":"{two}"}}}}}}}}"#
        );
        let inline = FileSecretKeyProvider::from_json(&json).expect("inline");
        assert_eq!(inline.active_version("totp-secret"), Some(2));
        let active = inline.active_key("totp-secret").expect("active");
        assert_eq!(active.version(), 2);
        assert_eq!(active.material().expose_secret(), &vec![2_u8; 32]);
        assert_eq!(
            inline
                .key("totp-secret", 1)
                .expect("key")
                .expect("present")
                .expose_secret(),
            &vec![1_u8; 32]
        );
        assert!(inline.reload().is_err());

        let path = std::env::temp_dir().join(format!(
            "sefir-keyring-{}.json",
            crate::crypto::random_hex(8).expect("name")
        ));
        std::fs::write(&path, &json).expect("write");
        let provider = FileSecretKeyProvider::open(&path).expect("open");
        assert_eq!(provider.active_version("totp-secret"), Some(2));
        let updated = format!(
            r#"{{"purposes":{{"totp-secret":{{"active":1,"keys":{{"1":"{one}","2":"{two}"}}}}}}}}"#
        );
        std::fs::write(&path, &updated).expect("write update");
        provider.reload().expect("reload");
        assert_eq!(provider.active_version("totp-secret"), Some(1));
        assert_eq!(
            provider
                .active_key("totp-secret")
                .expect("active")
                .material()
                .expose_secret(),
            &vec![1_u8; 32]
        );
        // Invalid reload leaves the previous ring intact.
        std::fs::write(&path, "{bad json").expect("write bad");
        assert!(provider.reload().is_err());
        assert_eq!(provider.active_version("totp-secret"), Some(1));
        let _ = std::fs::remove_file(&path);

        for invalid in [
            "",
            "{}",
            r#"{"purposes":{}}"#,
            r#"{"purposes":{"totp-secret":{"active":1,"keys":{}}}}"#,
            r#"{"purposes":{"totp-secret":{"active":3,"keys":{"1":"AAAA"}}}}"#,
            r#"{"purposes":{"totp-secret":{"active":1,"keys":{"0":"AAAA"}}}}"#,
            r#"{"purposes":{"totp-secret":{"active":1,"keys":{"1":"not base64!"}}}}"#,
            r#"{"purposes":{"totp-secret":{"active":1,"keys":{"1":""}}}}"#,
            r#"{"purposes":{"": { "active":1,"keys":{"1":"AAAA"}}}}"#,
            r#"{"purposes":{"totp-secret":{"active":1,"keys":{"1":5}}}}"#,
            r#"{"purposes":{"totp-secret":{"keys":{"1":"AAAA"}}}}"#,
        ] {
            assert!(
                FileSecretKeyProvider::from_json(invalid).is_err(),
                "expected invalid keyring: {invalid}"
            );
        }
        let _ = FileSecretKeyProvider::open("/does/not/exist/keyring.json").is_err();
        let _ = FileSecretKeyProvider::open(std::path::Path::new(".")).is_err();
    }
}
