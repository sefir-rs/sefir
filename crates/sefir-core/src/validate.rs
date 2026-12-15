//! Runtime validation shared with JSON Schema generation.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

/// A single field-level validation failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldError {
    /// Dot-separated path of the invalid field, for example `address.city` or
    /// `items[0].name`.
    pub field: String,
    /// Stable machine-readable rule code such as `length`, `range` or `email`.
    pub code: String,
    /// Human-readable explanation safe to return to the client.
    pub message: String,
}

/// A collection of field validation failures.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationErrors {
    /// Individual failures in the order they were discovered.
    pub errors: Vec<FieldError>,
}

impl ValidationErrors {
    /// Creates an empty collection.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` when no failures were recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.errors.is_empty()
    }

    /// Returns the number of recorded failures.
    #[must_use]
    pub fn len(&self) -> usize {
        self.errors.len()
    }

    /// Records a failure for `field`.
    pub fn push(
        &mut self,
        field: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) {
        self.errors.push(FieldError {
            field: field.into(),
            code: code.into(),
            message: message.into(),
        });
    }

    /// Returns the recorded failures.
    #[must_use]
    pub fn errors(&self) -> &[FieldError] {
        &self.errors
    }
}

impl fmt::Display for ValidationErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} validation error(s)", self.errors.len())
    }
}

impl std::error::Error for ValidationErrors {}

/// Joins a parent path and a field name into a validation path.
///
/// This is public for macro-generated code and is not part of the stable API.
#[doc(hidden)]
#[must_use]
pub fn join_path(parent: &str, field: &str) -> String {
    if parent.is_empty() {
        field.to_owned()
    } else {
        format!("{parent}.{field}")
    }
}

/// A value that can validate itself and nested values.
///
/// Derive this trait with `#[derive(Validate)]` from the `sefir` crate.
pub trait Validate {
    /// Validates `self`, appending any failures to `errors`.
    ///
    /// `path` is the location of `self` inside the request (empty at the
    /// root). Nested values extend it with their field names.
    fn validate(&self, path: &str, errors: &mut ValidationErrors);
}

/// Length access used by the `length` validation rule.
///
/// Implemented for strings, vectors and `Option<T>` so the same generated
/// code works for required and optional fields.
///
/// This is public for macro-generated code and is not part of the stable API.
#[doc(hidden)]
pub trait LengthCheck {
    /// Returns the character or item count, or `None` when absent.
    fn sefir_length(&self) -> Option<usize>;
}

impl LengthCheck for String {
    fn sefir_length(&self) -> Option<usize> {
        Some(self.chars().count())
    }
}

impl LengthCheck for str {
    fn sefir_length(&self) -> Option<usize> {
        Some(self.chars().count())
    }
}

impl<T> LengthCheck for Vec<T> {
    fn sefir_length(&self) -> Option<usize> {
        Some(self.len())
    }
}

impl<T: LengthCheck> LengthCheck for Option<T> {
    fn sefir_length(&self) -> Option<usize> {
        self.as_ref().and_then(LengthCheck::sefir_length)
    }
}

impl<T: LengthCheck + ?Sized> LengthCheck for &T {
    fn sefir_length(&self) -> Option<usize> {
        T::sefir_length(self)
    }
}

impl<T: LengthCheck + ?Sized> LengthCheck for Box<T> {
    fn sefir_length(&self) -> Option<usize> {
        T::sefir_length(self)
    }
}

/// Numeric access used by the `range` validation rule.
///
/// This is public for macro-generated code and is not part of the stable API.
#[doc(hidden)]
pub trait RangeCheck {
    /// Returns the numeric value as `f64`, or `None` when absent.
    fn sefir_number(&self) -> Option<f64>;
}

macro_rules! impl_range_check {
    ($($ty:ty),* $(,)?) => {
        $(
            impl RangeCheck for $ty {
                fn sefir_number(&self) -> Option<f64> {
                    Some(*self as f64)
                }
            }
        )*
    };
}

impl_range_check!(
    i8, i16, i32, i64, i128, isize, u8, u16, u32, u64, u128, usize, f32, f64
);

impl<T: RangeCheck> RangeCheck for Option<T> {
    fn sefir_number(&self) -> Option<f64> {
        self.as_ref().and_then(RangeCheck::sefir_number)
    }
}

impl<T: RangeCheck + ?Sized> RangeCheck for &T {
    fn sefir_number(&self) -> Option<f64> {
        T::sefir_number(self)
    }
}

impl<T: RangeCheck + ?Sized> RangeCheck for Box<T> {
    fn sefir_number(&self) -> Option<f64> {
        T::sefir_number(self)
    }
}

/// String access used by the `email` validation rule.
///
/// This is public for macro-generated code and is not part of the stable API.
#[doc(hidden)]
pub trait EmailCheck {
    /// Returns the string value, or `None` when absent.
    fn sefir_email(&self) -> Option<&str>;
}

impl EmailCheck for String {
    fn sefir_email(&self) -> Option<&str> {
        Some(self.as_str())
    }
}

impl EmailCheck for str {
    fn sefir_email(&self) -> Option<&str> {
        Some(self)
    }
}

impl<T: EmailCheck> EmailCheck for Option<T> {
    fn sefir_email(&self) -> Option<&str> {
        self.as_ref().and_then(EmailCheck::sefir_email)
    }
}

impl<T: EmailCheck + ?Sized> EmailCheck for &T {
    fn sefir_email(&self) -> Option<&str> {
        T::sefir_email(self)
    }
}

impl<T: EmailCheck + ?Sized> EmailCheck for Box<T> {
    fn sefir_email(&self) -> Option<&str> {
        T::sefir_email(self)
    }
}

/// Performs a structural, ASCII-only email check.
///
/// This rejects malformed addresses and obvious header-injection attempts. It
/// does not check deliverability, and v0.1 intentionally rejects non-ASCII
/// local parts and domains. A stricter or configurable email policy is planned
/// for the security module.
#[must_use]
pub fn is_valid_email(value: &str) -> bool {
    if value.is_empty() || value.len() > 254 || !value.is_ascii() {
        return false;
    }
    if value
        .bytes()
        .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
    {
        return false;
    }

    let mut parts = value.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };

    if local.is_empty() || local.len() > 64 || local.starts_with('.') || local.ends_with('.') {
        return false;
    }
    if local.contains("..") {
        return false;
    }
    let local_allowed = |byte: u8| {
        byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'/'
                    | b'='
                    | b'?'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'{'
                    | b'|'
                    | b'}'
                    | b'~'
                    | b'.'
            )
    };
    if !local.bytes().all(local_allowed) {
        return false;
    }

    if domain.is_empty() || domain.len() > 253 || !domain.contains('.') {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.iter().any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    }) {
        return false;
    }
    let Some(tld) = labels.last() else {
        return false;
    };
    tld.len() >= 2 && tld.bytes().all(|byte| byte.is_ascii_alphabetic())
}

macro_rules! impl_noop_validate {
    ($($ty:ty),* $(,)?) => {
        $(
            impl Validate for $ty {
                fn validate(&self, _path: &str, _errors: &mut ValidationErrors) {}
            }
        )*
    };
}

impl_noop_validate!(
    String,
    str,
    bool,
    i8,
    i16,
    i32,
    i64,
    i128,
    isize,
    u8,
    u16,
    u32,
    u64,
    u128,
    usize,
    f32,
    f64,
    Uuid,
    Value,
    ()
);

impl<T: Validate> Validate for Option<T> {
    fn validate(&self, path: &str, errors: &mut ValidationErrors) {
        if let Some(value) = self {
            value.validate(path, errors);
        }
    }
}

impl<T: Validate> Validate for Vec<T> {
    fn validate(&self, path: &str, errors: &mut ValidationErrors) {
        for (index, value) in self.iter().enumerate() {
            value.validate(&format!("{path}[{index}]"), errors);
        }
    }
}

impl<T: Validate + ?Sized> Validate for &T {
    fn validate(&self, path: &str, errors: &mut ValidationErrors) {
        T::validate(self, path, errors);
    }
}

impl<T: Validate + ?Sized> Validate for Box<T> {
    fn validate(&self, path: &str, errors: &mut ValidationErrors) {
        T::validate(self, path, errors);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_common_valid_email_addresses() {
        for email in [
            "ada@example.com",
            "ada.lovelace+rust@example.co.uk",
            "user_name@sub.example-domain.org",
            "a@b.co",
        ] {
            assert!(is_valid_email(email), "expected `{email}` to be valid");
        }
    }

    #[test]
    fn rejects_malformed_and_dangerous_email_addresses() {
        for email in [
            "",
            "plain",
            "a@b",
            "a@@example.com",
            "a@example..com",
            ".a@example.com",
            "a.@example.com",
            "a..b@example.com",
            "a@-example.com",
            "a@example-.com",
            "a@example.c",
            "a@example.123",
            "a b@example.com",
            "a@example.com\r\nBcc: victim@example.com",
            "tést@example.com",
        ] {
            assert!(!is_valid_email(email), "expected `{email}` to be rejected");
        }
    }

    #[test]
    fn validation_errors_join_nested_paths() {
        let mut errors = ValidationErrors::new();
        errors.push(join_path("address", "city"), "length", "too short");
        errors.push(join_path("", "title"), "length", "too short");
        assert_eq!(errors.errors()[0].field, "address.city");
        assert_eq!(errors.errors()[1].field, "title");
    }
}
