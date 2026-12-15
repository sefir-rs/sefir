//! Error types shared by `sefir-auth`.

use std::fmt;

/// Errors produced by authentication services and stores.
///
/// Extractor paths translate these errors into client-safe Problem Details:
/// invalid credentials become `401`, CSRF failures become `403`, and internal
/// store/configuration failures are logged and returned as a generic `500`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// A backing store operation failed.
    Store(String),
    /// Configuration is missing, invalid, or unsafe.
    Config(String),
    /// A password hashing or verification operation failed unexpectedly.
    Password(String),
    /// A JWT, JWK set, or token operation failed.
    Token(String),
    /// The operating system random number generator failed.
    Rng(String),
    /// An MFA/TOTP/recovery-code operation failed.
    Mfa(String),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(message) => write!(f, "authentication store error: {message}"),
            Self::Config(message) => write!(f, "authentication configuration error: {message}"),
            Self::Password(message) => write!(f, "password operation failed: {message}"),
            Self::Token(message) => write!(f, "token operation failed: {message}"),
            Self::Rng(message) => write!(f, "random number generation failed: {message}"),
            Self::Mfa(message) => write!(f, "MFA operation failed: {message}"),
        }
    }
}

impl std::error::Error for AuthError {}
