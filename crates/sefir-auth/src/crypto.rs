//! Small cryptographic helpers built on audited crates.
//!
//! No custom cryptographic primitives live here: randomness comes from
//! `getrandom`, hashing from `sha2`, encoding from `base64`, and comparisons
//! from `subtle`.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::AuthError;

pub(crate) fn random_token(num_bytes: usize) -> Result<String, AuthError> {
    let mut buffer = vec![0_u8; num_bytes];
    getrandom::fill(&mut buffer).map_err(|error| AuthError::Rng(error.to_string()))?;
    Ok(URL_SAFE_NO_PAD.encode(buffer))
}

pub(crate) fn random_hex(num_bytes: usize) -> Result<String, AuthError> {
    let mut buffer = vec![0_u8; num_bytes];
    getrandom::fill(&mut buffer).map_err(|error| AuthError::Rng(error.to_string()))?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(num_bytes * 2);
    for byte in buffer {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    Ok(output)
}

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut output = [0_u8; 32];
    output.copy_from_slice(&digest);
    output
}

pub(crate) fn sha256_token(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(sha256(data))
}

pub(crate) fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len() && bool::from(left.ct_eq(right))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_tokens_are_unique_and_url_safe() {
        let first = random_token(32).expect("token");
        let second = random_token(32).expect("token");
        assert_ne!(first, second);
        assert_eq!(first.len(), 43);
        assert!(
            first
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        );
    }

    #[test]
    fn constant_time_eq_requires_equal_length_and_content() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }
}
