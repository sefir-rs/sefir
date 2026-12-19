//! Authenticated encryption for TOTP secrets at rest.
//!
//! Uses XChaCha20-Poly1305 (RustCrypto `chacha20poly1305`) with a random
//! 24-byte nonce per value and the record subject as associated data. Sealed
//! values are versioned (`v1:<base64url(nonce || ciphertext || tag)>`) so the
//! format can evolve. Applications remain responsible for storing the key
//! outside the database (KMS/secret manager), limiting access to it, and
//! rotating it with a re-encryption plan.

use std::fmt;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use sefir_core::Secret;

use crate::error::AuthError;
use crate::key_provider::SecretKeyProvider;

const VERSION_PREFIX: &str = "v1:";
const KEY_BYTES: usize = 32;
const NONCE_BYTES: usize = 24;
const TAG_BYTES: usize = 16;
const AAD_DOMAIN: &[u8] = b"sefir-totp-secret-v1:";
const V2_PREFIX: &str = "v2:";
const V2_AAD_DOMAIN: &[u8] = b"sefir-totp-secret-v2:";

/// Default key purpose used by [`VersionedTotpCipher`].
pub const TOTP_SECRET_KEY_PURPOSE: &str = "totp-secret";

/// Encrypts and decrypts TOTP secrets with XChaCha20-Poly1305.
///
/// Each [`TotpSecretCipher::seal`] call generates a fresh random nonce and
/// binds the ciphertext to the supplied subject (for example `user-alice`), so
/// a sealed secret copied to another account fails authentication. The key is
/// zeroized on drop and redacted from `Debug`; [`TotpSecretCipher::key_base64`]
/// returns the key wrapped in [`Secret`] for storage in a secret manager.
#[derive(Clone)]
pub struct TotpSecretCipher {
    cipher: XChaCha20Poly1305,
    key: Secret<Vec<u8>>,
}

impl fmt::Debug for TotpSecretCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpSecretCipher")
            .field("algorithm", &"XChaCha20-Poly1305")
            .field("version", &"v1")
            .finish_non_exhaustive()
    }
}

impl TotpSecretCipher {
    /// Generates a fresh random 256-bit key using the operating system RNG.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Rng`] if secure randomness fails.
    pub fn generate() -> Result<Self, AuthError> {
        let mut key = vec![0_u8; KEY_BYTES];
        getrandom::fill(&mut key).map_err(|error| AuthError::Rng(error.to_string()))?;
        Ok(Self::from_key_bytes(key))
    }

    /// Loads a cipher from a base64url-encoded 32-byte key (for example from a
    /// secret manager or environment secret). Surrounding whitespace is
    /// ignored.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] if the value is not valid base64url or
    /// does not decode to exactly 32 bytes.
    pub fn from_base64(encoded: &str) -> Result<Self, AuthError> {
        let decoded = URL_SAFE_NO_PAD.decode(encoded.trim()).map_err(|_| {
            AuthError::Config("TOTP encryption key is not valid base64url".to_owned())
        })?;
        if decoded.len() != KEY_BYTES {
            return Err(AuthError::Config(format!(
                "TOTP encryption key must decode to {KEY_BYTES} bytes"
            )));
        }
        Ok(Self::from_key_bytes(decoded))
    }

    /// Returns the base64url-encoded key wrapped in [`Secret`] so it is
    /// redacted in `Debug`/`Serialize`. Store it only in a secret manager or
    /// equivalent; never log or commit it.
    #[must_use]
    pub fn key_base64(&self) -> Secret<String> {
        Secret::new(URL_SAFE_NO_PAD.encode(self.key.expose_secret()))
    }

    /// Encrypts `plaintext` bound to `subject`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Rng`] if nonce generation fails or
    /// [`AuthError::Mfa`] if encryption fails.
    pub fn seal(&self, subject: &str, plaintext: &str) -> Result<String, AuthError> {
        let mut nonce_bytes = [0_u8; NONCE_BYTES];
        getrandom::fill(&mut nonce_bytes).map_err(|error| AuthError::Rng(error.to_string()))?;
        let nonce = XNonce::from(nonce_bytes);
        let aad = associated_data(subject);
        let ciphertext = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: &aad,
                },
            )
            .map_err(|_| AuthError::Mfa("could not encrypt TOTP secret".to_owned()))?;
        let mut combined = Vec::with_capacity(NONCE_BYTES + ciphertext.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ciphertext);
        Ok(format!(
            "{VERSION_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(combined)
        ))
    }

    /// Decrypts a value produced by [`TotpSecretCipher::seal`] for the same
    /// `subject` and key. Returns the plaintext wrapped in [`Secret`].
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Mfa`] for an unsupported version prefix, malformed
    /// encoding, too-short payload, wrong key/subject, tampered ciphertext, or
    /// non-UTF-8 plaintext. Error messages never include secret material.
    pub fn open(&self, subject: &str, sealed: &str) -> Result<Secret<String>, AuthError> {
        let encoded = sealed.strip_prefix(VERSION_PREFIX).ok_or_else(|| {
            AuthError::Mfa("encrypted TOTP secret has an unsupported format".to_owned())
        })?;
        let combined = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| {
            AuthError::Mfa("encrypted TOTP secret is not valid base64url".to_owned())
        })?;
        if combined.len() < NONCE_BYTES + TAG_BYTES {
            return Err(AuthError::Mfa(
                "encrypted TOTP secret is too short".to_owned(),
            ));
        }
        let (nonce_bytes, ciphertext) = combined.split_at(NONCE_BYTES);
        let nonce = XNonce::try_from(nonce_bytes)
            .map_err(|_| AuthError::Mfa("encrypted TOTP secret has an invalid nonce".to_owned()))?;
        let aad = associated_data(subject);
        let plaintext = self
            .cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                AuthError::Mfa("encrypted TOTP secret could not be decrypted".to_owned())
            })?;
        let text = String::from_utf8(plaintext)
            .map_err(|_| AuthError::Mfa("decrypted TOTP secret is not valid UTF-8".to_owned()))?;
        Ok(Secret::new(text))
    }

    fn from_checked_material(material: Secret<Vec<u8>>) -> Result<Self, AuthError> {
        if material.expose_secret().len() != KEY_BYTES {
            return Err(AuthError::Config(
                "TOTP encryption key must be exactly 32 bytes".to_owned(),
            ));
        }
        Ok(Self::from_key_bytes(material.expose_secret().clone()))
    }

    #[allow(
        clippy::expect_used,
        reason = "callers validate that the key is exactly 32 bytes"
    )]
    fn from_key_bytes(key: Vec<u8>) -> Self {
        let key_array =
            Key::try_from(key.as_slice()).expect("from_key_bytes is only called with 32-byte keys");
        let cipher = XChaCha20Poly1305::new(&key_array);
        Self {
            cipher,
            key: Secret::new(key),
        }
    }
}

/// Versioned TOTP cipher backed by a [`SecretKeyProvider`].
///
/// New encryptions use format `v2:<key_version>:<base64url(nonce || ciphertext
/// || tag)>` and the active key for [`TOTP_SECRET_KEY_PURPOSE`] (or a custom
/// purpose). Existing `v1:` values are still decrypted with key version 1 and
/// can be migrated with [`VersionedTotpCipher::reencrypt`]. Each version has
/// its own AAD bound to the key version and subject.
#[derive(Clone)]
pub struct VersionedTotpCipher {
    provider: Arc<dyn SecretKeyProvider>,
    purpose: String,
}

impl fmt::Debug for VersionedTotpCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VersionedTotpCipher")
            .field("algorithm", &"XChaCha20-Poly1305")
            .field("purpose", &self.purpose)
            .finish_non_exhaustive()
    }
}

/// Outcome of [`VersionedTotpCipher::reencrypt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReencryptedTotpSecret {
    /// Sealed value to store (unchanged when `rotated` is false).
    pub sealed: String,
    /// `true` when the value was re-encrypted under the active key/format.
    pub rotated: bool,
    /// Key version of the returned sealed value.
    pub key_version: u32,
}

impl VersionedTotpCipher {
    /// Creates a cipher using [`TOTP_SECRET_KEY_PURPOSE`].
    #[must_use]
    pub fn new(provider: Arc<dyn SecretKeyProvider>) -> Self {
        Self {
            provider,
            purpose: TOTP_SECRET_KEY_PURPOSE.to_owned(),
        }
    }

    /// Creates a cipher using a custom key purpose.
    #[must_use]
    pub fn with_purpose(provider: Arc<dyn SecretKeyProvider>, purpose: impl Into<String>) -> Self {
        Self {
            provider,
            purpose: purpose.into(),
        }
    }

    /// Returns the key purpose this cipher requests from the provider.
    #[must_use]
    pub fn purpose(&self) -> &str {
        &self.purpose
    }

    /// Encrypts `plaintext` for `subject` using the active key version.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] when key material is not 32 bytes,
    /// [`AuthError::Rng`] on nonce failure, or [`AuthError::Mfa`] on cipher
    /// failure.
    pub fn seal(&self, subject: &str, plaintext: &str) -> Result<String, AuthError> {
        let active = self.provider.active_key(&self.purpose)?;
        if active.version() == 0 {
            return Err(AuthError::Config(
                "TOTP key version must be at least 1".to_owned(),
            ));
        }
        let cipher = cipher_from_material(active.material())?;
        let payload = encrypt_payload(
            &cipher,
            &associated_data_v2(active.version(), subject),
            plaintext,
        )?;
        Ok(format!("{V2_PREFIX}{}:{payload}", active.version()))
    }

    /// Decrypts a versioned `v2:` value or a legacy `v1:` value.
    ///
    /// Legacy `v1:` values use key version 1 from the provider. Error messages
    /// never include secret material.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Config`] for invalid key material/length or
    /// [`AuthError::Mfa`] for malformed, unsupported, tampered, or wrong-key
    /// ciphertexts.
    pub fn open(&self, subject: &str, sealed: &str) -> Result<Secret<String>, AuthError> {
        if sealed.starts_with(VERSION_PREFIX) {
            let material = self.provider.key(&self.purpose, 1)?.ok_or_else(|| {
                AuthError::Mfa("legacy TOTP key version 1 is not configured".to_owned())
            })?;
            let cipher = TotpSecretCipher::from_checked_material(material)?;
            return cipher.open(subject, sealed);
        }
        let body = sealed.strip_prefix(V2_PREFIX).ok_or_else(|| {
            AuthError::Mfa("encrypted TOTP secret has an unsupported format".to_owned())
        })?;
        let (version_text, payload) = body.split_once(':').ok_or_else(|| {
            AuthError::Mfa("encrypted TOTP secret has an unsupported format".to_owned())
        })?;
        let version = version_text.parse::<u32>().map_err(|_| {
            AuthError::Mfa("encrypted TOTP secret has an invalid key version".to_owned())
        })?;
        if version == 0 {
            return Err(AuthError::Mfa(
                "encrypted TOTP secret has an invalid key version".to_owned(),
            ));
        }
        let material = self.provider.key(&self.purpose, version)?.ok_or_else(|| {
            AuthError::Mfa("encrypted TOTP secret uses an unavailable key version".to_owned())
        })?;
        let cipher = cipher_from_material(&material)?;
        let combined = URL_SAFE_NO_PAD.decode(payload).map_err(|_| {
            AuthError::Mfa("encrypted TOTP secret is not valid base64url".to_owned())
        })?;
        if combined.len() < NONCE_BYTES + TAG_BYTES {
            return Err(AuthError::Mfa(
                "encrypted TOTP secret is too short".to_owned(),
            ));
        }
        let (nonce_bytes, ciphertext) = combined.split_at(NONCE_BYTES);
        let nonce = XNonce::try_from(nonce_bytes)
            .map_err(|_| AuthError::Mfa("encrypted TOTP secret has an invalid nonce".to_owned()))?;
        let aad = associated_data_v2(version, subject);
        let plaintext = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                AuthError::Mfa("encrypted TOTP secret could not be decrypted".to_owned())
            })?;
        let text = String::from_utf8(plaintext)
            .map_err(|_| AuthError::Mfa("decrypted TOTP secret is not valid UTF-8".to_owned()))?;
        Ok(Secret::new(text))
    }

    /// Returns the key version encoded in a sealed value (`v1:` maps to 1).
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Mfa`] for unsupported/malformed version prefixes.
    pub fn key_version(&self, sealed: &str) -> Result<u32, AuthError> {
        if sealed.starts_with(VERSION_PREFIX) {
            return Ok(1);
        }
        let body = sealed.strip_prefix(V2_PREFIX).ok_or_else(|| {
            AuthError::Mfa("encrypted TOTP secret has an unsupported format".to_owned())
        })?;
        let (version_text, _) = body.split_once(':').ok_or_else(|| {
            AuthError::Mfa("encrypted TOTP secret has an unsupported format".to_owned())
        })?;
        let version = version_text.parse::<u32>().map_err(|_| {
            AuthError::Mfa("encrypted TOTP secret has an invalid key version".to_owned())
        })?;
        if version == 0 {
            return Err(AuthError::Mfa(
                "encrypted TOTP secret has an invalid key version".to_owned(),
            ));
        }
        Ok(version)
    }

    /// Re-encrypts a sealed secret with the active key/format when needed.
    ///
    /// Legacy `v1:` values and values under an older key version are opened
    /// with their recorded version and sealed with the active version. Values
    /// already stored as `v2:` under the active version are returned unchanged
    /// with `rotated = false`. Callers should persist the returned `sealed`
    /// value and rely on at-most-once/transactional update semantics.
    ///
    /// # Errors
    ///
    /// Returns decryption/sealing errors as for [`Self::open`]/[`Self::seal`].
    pub fn reencrypt(
        &self,
        subject: &str,
        sealed: &str,
    ) -> Result<ReencryptedTotpSecret, AuthError> {
        let recorded_version = self.key_version(sealed)?;
        let active = self.provider.active_key(&self.purpose)?;
        if sealed.starts_with(V2_PREFIX) && recorded_version == active.version() {
            return Ok(ReencryptedTotpSecret {
                sealed: sealed.to_owned(),
                rotated: false,
                key_version: recorded_version,
            });
        }
        let plaintext = self.open(subject, sealed)?;
        let rotated = self.seal(subject, plaintext.expose_secret())?;
        Ok(ReencryptedTotpSecret {
            sealed: rotated,
            rotated: true,
            key_version: active.version(),
        })
    }
}

fn cipher_from_material(material: &Secret<Vec<u8>>) -> Result<XChaCha20Poly1305, AuthError> {
    let key_array = Key::try_from(material.expose_secret().as_slice()).map_err(|_| {
        AuthError::Config("TOTP encryption key must be exactly 32 bytes".to_owned())
    })?;
    Ok(XChaCha20Poly1305::new(&key_array))
}

fn encrypt_payload(
    cipher: &XChaCha20Poly1305,
    aad: &[u8],
    plaintext: &str,
) -> Result<String, AuthError> {
    let mut nonce_bytes = [0_u8; NONCE_BYTES];
    getrandom::fill(&mut nonce_bytes).map_err(|error| AuthError::Rng(error.to_string()))?;
    let nonce = XNonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext.as_bytes(),
                aad,
            },
        )
        .map_err(|_| AuthError::Mfa("could not encrypt TOTP secret".to_owned()))?;
    let mut combined = Vec::with_capacity(NONCE_BYTES + ciphertext.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&ciphertext);
    Ok(URL_SAFE_NO_PAD.encode(combined))
}

fn associated_data_v2(version: u32, subject: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(V2_AAD_DOMAIN.len() + 4 + 1 + subject.len());
    aad.extend_from_slice(V2_AAD_DOMAIN);
    aad.extend_from_slice(&version.to_be_bytes());
    aad.push(b':');
    aad.extend_from_slice(subject.as_bytes());
    aad
}

/// Object-safe seal/open interface shared by [`TotpSecretCipher`] and
/// [`VersionedTotpCipher`] for framework helpers.
pub trait TotpSecretProtector: Send + Sync {
    /// Seals a TOTP secret bound to `subject`.
    ///
    /// # Errors
    ///
    /// Returns encryption/key errors as described on the implementation.
    fn seal(&self, subject: &str, plaintext: &str) -> Result<String, AuthError>;
    /// Opens a sealed TOTP secret bound to `subject`.
    ///
    /// # Errors
    ///
    /// Returns decryption/key errors as described on the implementation.
    fn open(&self, subject: &str, sealed: &str) -> Result<Secret<String>, AuthError>;
}

impl TotpSecretProtector for TotpSecretCipher {
    fn seal(&self, subject: &str, plaintext: &str) -> Result<String, AuthError> {
        TotpSecretCipher::seal(self, subject, plaintext)
    }

    fn open(&self, subject: &str, sealed: &str) -> Result<Secret<String>, AuthError> {
        TotpSecretCipher::open(self, subject, sealed)
    }
}

impl TotpSecretProtector for VersionedTotpCipher {
    fn seal(&self, subject: &str, plaintext: &str) -> Result<String, AuthError> {
        VersionedTotpCipher::seal(self, subject, plaintext)
    }

    fn open(&self, subject: &str, sealed: &str) -> Result<Secret<String>, AuthError> {
        VersionedTotpCipher::open(self, subject, sealed)
    }
}

fn associated_data(subject: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_DOMAIN.len() + subject.len());
    aad.extend_from_slice(AAD_DOMAIN);
    aad.extend_from_slice(subject.as_bytes());
    aad
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_open_roundtrip_with_unique_nonces_and_subject_binding() {
        let cipher = TotpSecretCipher::generate().expect("cipher");
        let secret = "JBSWY3DPEHPK3PXP";
        let first = cipher.seal("user-alice", secret).expect("seal");
        let second = cipher.seal("user-alice", secret).expect("seal");

        assert!(first.starts_with("v1:"));
        assert_ne!(first, second, "fresh nonce per seal");
        assert!(!first.contains(secret));
        assert_eq!(
            cipher
                .open("user-alice", &first)
                .expect("open")
                .expose_secret(),
            secret
        );
        assert_eq!(
            cipher
                .open("user-alice", &second)
                .expect("open")
                .expose_secret(),
            secret
        );

        // A sealed secret is bound to its subject and cannot be moved to
        // another account, even with the same key.
        assert!(cipher.open("user-bob", &first).is_err());

        let other = TotpSecretCipher::generate().expect("cipher");
        assert!(other.open("user-alice", &first).is_err());
    }

    #[test]
    fn tampering_and_malformed_values_are_rejected_without_secret_leaks() {
        let cipher = TotpSecretCipher::generate().expect("cipher");
        let sealed = cipher.seal("user-alice", "secret-value").expect("seal");

        let mut damaged = sealed.clone().into_bytes();
        let last = damaged.last_mut().expect("non-empty");
        *last = if *last == b'A' { b'B' } else { b'A' };
        let damaged = String::from_utf8(damaged).expect("ascii");
        let error = cipher.open("user-alice", &damaged).expect_err("tampered");
        assert!(!error.to_string().contains("secret-value"));

        let error = cipher
            .open("user-alice", "v2:AAAA")
            .expect_err("unsupported version");
        assert!(!error.to_string().contains("secret-value"));
        assert!(cipher.open("user-alice", "v1:not base64!").is_err());
        // Valid base64url but shorter than nonce + tag.
        assert!(cipher.open("user-alice", "v1:AAAA").is_err());
        assert!(cipher.open("user-alice", "").is_err());
    }

    #[test]
    fn key_export_roundtrips_and_invalid_keys_are_rejected() {
        let cipher = TotpSecretCipher::generate().expect("cipher");
        let exported = cipher.key_base64();
        assert_eq!(exported.expose_secret().len(), 43);
        assert_eq!(format!("{exported:?}"), "Secret([REDACTED])");
        assert_eq!(
            serde_json::to_string(&exported).expect("serializes"),
            "\"[REDACTED]\""
        );
        let debug = format!("{cipher:?}");
        assert!(debug.contains("XChaCha20-Poly1305"));
        assert!(!debug.contains(exported.expose_secret()));

        let restored = TotpSecretCipher::from_base64(exported.expose_secret()).expect("restore");
        let sealed = cipher.seal("user-alice", "shared-secret").expect("seal");
        assert_eq!(
            restored
                .open("user-alice", &sealed)
                .expect("open")
                .expose_secret(),
            "shared-secret"
        );
        // Whitespace around a stored key is tolerated.
        let padded = format!("  {}\n", exported.expose_secret());
        assert!(TotpSecretCipher::from_base64(&padded).is_ok());

        assert!(TotpSecretCipher::from_base64("").is_err());
        assert!(TotpSecretCipher::from_base64("not base64!").is_err());
        assert!(TotpSecretCipher::from_base64("AAAA").is_err());
        let short_key = URL_SAFE_NO_PAD.encode([7_u8; 16]);
        assert!(TotpSecretCipher::from_base64(&short_key).is_err());
        let long_key = URL_SAFE_NO_PAD.encode([7_u8; 33]);
        assert!(TotpSecretCipher::from_base64(&long_key).is_err());
    }

    #[test]
    fn versioned_cipher_rotates_and_keeps_legacy_v1_compatible() {
        use crate::key_provider::InMemoryKeyProvider;
        use std::sync::Arc;

        let legacy_cipher = TotpSecretCipher::from_base64(&URL_SAFE_NO_PAD.encode([1_u8; 32]))
            .expect("legacy cipher");
        let legacy_sealed = legacy_cipher
            .seal("user-alice", "LEGACY-SECRET")
            .expect("legacy seal");
        assert!(legacy_sealed.starts_with("v1:"));

        let provider = Arc::new(
            InMemoryKeyProvider::new()
                .with_key(TOTP_SECRET_KEY_PURPOSE, 1, Secret::new(vec![1_u8; 32]))
                .expect("key one")
                .with_key(TOTP_SECRET_KEY_PURPOSE, 2, Secret::new(vec![2_u8; 32]))
                .expect("key two")
                .activate(TOTP_SECRET_KEY_PURPOSE, 2)
                .expect("activate two"),
        );
        let cipher = VersionedTotpCipher::new(provider.clone());
        assert_eq!(cipher.purpose(), TOTP_SECRET_KEY_PURPOSE);
        assert_eq!(cipher.key_version(&legacy_sealed).expect("version"), 1);
        assert_eq!(
            cipher
                .open("user-alice", &legacy_sealed)
                .expect("legacy open")
                .expose_secret(),
            "LEGACY-SECRET"
        );
        let migrated = cipher
            .reencrypt("user-alice", &legacy_sealed)
            .expect("reencrypt legacy");
        assert!(migrated.rotated);
        assert_eq!(migrated.key_version, 2);
        assert!(migrated.sealed.starts_with("v2:2:"));
        assert_eq!(
            cipher
                .open("user-alice", &migrated.sealed)
                .expect("open migrated")
                .expose_secret(),
            "LEGACY-SECRET"
        );
        let unchanged = cipher
            .reencrypt("user-alice", &migrated.sealed)
            .expect("reencrypt no-op");
        assert!(!unchanged.rotated);
        assert_eq!(unchanged.sealed, migrated.sealed);

        // New seals use the active version 2 and are version-bound.
        let fresh = cipher.seal("user-bob", "NEW-SECRET").expect("seal v2");
        assert!(fresh.starts_with("v2:2:"));
        assert_eq!(cipher.key_version(&fresh).expect("version"), 2);
        assert_eq!(
            cipher
                .open("user-bob", &fresh)
                .expect("open v2")
                .expose_secret(),
            "NEW-SECRET"
        );
        assert!(cipher.open("user-alice", &fresh).is_err());
        let debug = format!("{cipher:?}");
        assert!(debug.contains("XChaCha20-Poly1305"));
        assert!(!debug.contains("NEW-SECRET"));

        // After retiring key version 1, v1 values fail while v2 still works.
        let v2_only = Arc::new(
            InMemoryKeyProvider::new()
                .with_key(TOTP_SECRET_KEY_PURPOSE, 2, Secret::new(vec![2_u8; 32]))
                .expect("key two")
                .activate(TOTP_SECRET_KEY_PURPOSE, 2)
                .expect("activate two"),
        );
        let v2_cipher = VersionedTotpCipher::new(v2_only);
        assert!(v2_cipher.open("user-alice", &legacy_sealed).is_err());
        assert_eq!(
            v2_cipher
                .open("user-alice", &migrated.sealed)
                .expect("migrated works")
                .expose_secret(),
            "LEGACY-SECRET"
        );
        assert!(v2_cipher.open("user-alice", "v3:1:AAAA").is_err());
        assert!(v2_cipher.open("user-alice", "v2:0:AAAA").is_err());
        assert!(v2_cipher.open("user-alice", "v2:x:AAAA").is_err());
        assert!(v2_cipher.reencrypt("user-alice", &migrated.sealed).is_ok());
    }
}
