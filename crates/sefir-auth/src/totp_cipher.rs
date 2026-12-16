//! Authenticated encryption for TOTP secrets at rest.
//!
//! Uses XChaCha20-Poly1305 (RustCrypto `chacha20poly1305`) with a random
//! 24-byte nonce per value and the record subject as associated data. Sealed
//! values are versioned (`v1:<base64url(nonce || ciphertext || tag)>`) so the
//! format can evolve. Applications remain responsible for storing the key
//! outside the database (KMS/secret manager), limiting access to it, and
//! rotating it with a re-encryption plan.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use sefir_core::Secret;

use crate::error::AuthError;

const VERSION_PREFIX: &str = "v1:";
const KEY_BYTES: usize = 32;
const NONCE_BYTES: usize = 24;
const TAG_BYTES: usize = 16;
const AAD_DOMAIN: &[u8] = b"sefir-totp-secret-v1:";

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
}
