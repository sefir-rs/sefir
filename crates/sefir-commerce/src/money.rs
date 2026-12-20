//! Currency and money primitives.
//!
//! Amounts are signed 64-bit integers in the currency's minor unit (kuruş,
//! cent, yen). Floating point is never used for money.

use std::fmt;

use sefir::prelude::{Schema, Validate};
use sefir::{ValidationErrors, serde_json::json};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Largest accepted unit price in minor units (10^12).
///
/// The cap keeps every line, cart, and order total far below `i64::MAX`.
pub const MAX_PRICE_MINOR: i64 = 1_000_000_000_000;

/// Errors from money arithmetic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MoneyError {
    /// Two amounts in different currencies were combined.
    CurrencyMismatch {
        /// Currency of the left operand.
        left: Currency,
        /// Currency of the right operand.
        right: Currency,
    },
    /// The result does not fit in 64 bits.
    Overflow,
    /// The input could not be parsed or is out of range.
    Invalid(String),
}

impl fmt::Display for MoneyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CurrencyMismatch { left, right } => {
                write!(f, "cannot combine {left} and {right} amounts")
            }
            Self::Overflow => f.write_str("amount overflow"),
            Self::Invalid(reason) => write!(f, "invalid amount: {reason}"),
        }
    }
}

impl std::error::Error for MoneyError {}

macro_rules! currencies {
    ($($variant:ident => ($code:literal, $exponent:literal)),+ $(,)?) => {
        /// An ISO 4217 currency from the supported set.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum Currency {
            $(
                #[doc = concat!("ISO 4217 `", $code, "`.")]
                $variant,
            )+
        }

        impl Currency {
            /// Every supported currency.
            pub const ALL: &'static [Currency] = &[$(Currency::$variant),+];

            /// The three-letter ISO 4217 code.
            #[must_use]
            pub const fn code(self) -> &'static str {
                match self { $(Currency::$variant => $code),+ }
            }

            /// The number of minor-unit digits (2 for USD, 0 for JPY, 3 for KWD).
            #[must_use]
            pub const fn exponent(self) -> u32 {
                match self { $(Currency::$variant => $exponent),+ }
            }

            /// Parses an upper-case ISO 4217 code.
            #[must_use]
            pub fn from_code(code: &str) -> Option<Currency> {
                match code { $($code => Some(Currency::$variant),)+ _ => None }
            }
        }
    };
}

currencies! {
    Try => ("TRY", 2),
    Usd => ("USD", 2),
    Eur => ("EUR", 2),
    Gbp => ("GBP", 2),
    Chf => ("CHF", 2),
    Cad => ("CAD", 2),
    Aud => ("AUD", 2),
    Sek => ("SEK", 2),
    Nok => ("NOK", 2),
    Dkk => ("DKK", 2),
    Pln => ("PLN", 2),
    Czk => ("CZK", 2),
    Aed => ("AED", 2),
    Sar => ("SAR", 2),
    Jpy => ("JPY", 0),
    Krw => ("KRW", 0),
    Kwd => ("KWD", 3),
    Bhd => ("BHD", 3),
}

impl fmt::Display for Currency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl Serialize for Currency {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.code())
    }
}

impl<'de> Deserialize<'de> for Currency {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let code = String::deserialize(deserializer)?;
        Currency::from_code(&code)
            .ok_or_else(|| serde::de::Error::custom(format!("unsupported currency `{code}`")))
    }
}

impl Schema for Currency {
    fn schema() -> sefir::serde_json::Value {
        let codes: Vec<&str> = Currency::ALL.iter().map(|c| c.code()).collect();
        json!({ "type": "string", "enum": codes, "description": "ISO 4217 currency code" })
    }
}

impl Validate for Currency {
    fn validate(&self, _path: &str, _errors: &mut ValidationErrors) {}
}

/// An amount of money in a currency's minor unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Money {
    #[serde(rename = "amount_minor")]
    amount: i64,
    currency: Currency,
}

impl Money {
    /// Creates an amount from minor units.
    #[must_use]
    pub const fn new(amount_minor: i64, currency: Currency) -> Self {
        Self {
            amount: amount_minor,
            currency,
        }
    }

    /// Zero in `currency`.
    #[must_use]
    pub const fn zero(currency: Currency) -> Self {
        Self::new(0, currency)
    }

    /// The amount in minor units.
    #[must_use]
    pub const fn amount_minor(self) -> i64 {
        self.amount
    }

    /// The currency.
    #[must_use]
    pub const fn currency(self) -> Currency {
        self.currency
    }

    /// Returns `true` for a zero amount.
    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.amount == 0
    }

    /// Adds two amounts of the same currency.
    ///
    /// # Errors
    ///
    /// Returns [`MoneyError::CurrencyMismatch`] or [`MoneyError::Overflow`].
    pub fn checked_add(self, other: Money) -> Result<Money, MoneyError> {
        self.same_currency(other)?;
        let amount = self
            .amount
            .checked_add(other.amount)
            .ok_or(MoneyError::Overflow)?;
        Ok(Money::new(amount, self.currency))
    }

    /// Subtracts an amount of the same currency.
    ///
    /// # Errors
    ///
    /// Returns [`MoneyError::CurrencyMismatch`] or [`MoneyError::Overflow`].
    pub fn checked_sub(self, other: Money) -> Result<Money, MoneyError> {
        self.same_currency(other)?;
        let amount = self
            .amount
            .checked_sub(other.amount)
            .ok_or(MoneyError::Overflow)?;
        Ok(Money::new(amount, self.currency))
    }

    /// Multiplies by a quantity.
    ///
    /// # Errors
    ///
    /// Returns [`MoneyError::Overflow`] when the product does not fit.
    pub fn checked_mul(self, quantity: i64) -> Result<Money, MoneyError> {
        let amount = self
            .amount
            .checked_mul(quantity)
            .ok_or(MoneyError::Overflow)?;
        Ok(Money::new(amount, self.currency))
    }

    /// Parses a decimal string such as `"19.99"` into minor units.
    ///
    /// More fractional digits than the currency allows are rejected rather
    /// than rounded.
    ///
    /// # Errors
    ///
    /// Returns [`MoneyError::Invalid`] for malformed or out-of-range input.
    pub fn parse(text: &str, currency: Currency) -> Result<Money, MoneyError> {
        let invalid = |reason: &str| MoneyError::Invalid(reason.to_owned());
        let (whole, fraction) = match text.split_once('.') {
            Some((whole, fraction)) => (whole, fraction),
            None => (text, ""),
        };
        let digits = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
        if whole.is_empty() || !digits(whole) || !digits(fraction) {
            return Err(invalid("expected digits with an optional fraction"));
        }
        let exponent = currency.exponent() as usize;
        if fraction.len() > exponent {
            return Err(invalid("too many fractional digits for this currency"));
        }
        let padded = format!("{fraction:0<exponent$}");
        let combined = format!("{whole}{padded}");
        let amount: i64 = combined.parse().map_err(|_| MoneyError::Overflow)?;
        if amount > MAX_PRICE_MINOR {
            return Err(invalid("amount exceeds the supported maximum"));
        }
        Ok(Money::new(amount, currency))
    }

    fn same_currency(self, other: Money) -> Result<(), MoneyError> {
        if self.currency == other.currency {
            Ok(())
        } else {
            Err(MoneyError::CurrencyMismatch {
                left: self.currency,
                right: other.currency,
            })
        }
    }
}

impl fmt::Display for Money {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let exponent = self.currency.exponent();
        let sign = if self.amount < 0 { "-" } else { "" };
        let magnitude = self.amount.unsigned_abs();
        if exponent == 0 {
            return write!(f, "{sign}{magnitude} {}", self.currency);
        }
        let divisor = 10u64.pow(exponent);
        write!(
            f,
            "{sign}{}.{:0width$} {}",
            magnitude / divisor,
            magnitude % divisor,
            self.currency,
            width = exponent as usize
        )
    }
}

impl Schema for Money {
    fn schema() -> sefir::serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "amount_minor": { "type": "integer", "description": "Amount in the currency's minor unit" },
                "currency": Currency::schema(),
            },
            "required": ["amount_minor", "currency"],
            "additionalProperties": false,
        })
    }
}

impl Validate for Money {
    fn validate(&self, path: &str, errors: &mut ValidationErrors) {
        if self.amount < 0 || self.amount > MAX_PRICE_MINOR {
            errors.push(
                format!("{path}.amount_minor"),
                "range",
                format!("must be between 0 and {MAX_PRICE_MINOR}"),
            );
        }
    }
}

/// Multiplies `value` by `numerator / denominator`, rounding half away from
/// zero. `denominator` must be positive.
pub(crate) fn mul_div_round(
    value: i64,
    numerator: i64,
    denominator: i64,
) -> Result<i64, MoneyError> {
    debug_assert!(denominator > 0);
    let product = i128::from(value) * i128::from(numerator);
    let divisor = i128::from(denominator);
    let quotient = product / divisor;
    let remainder = product % divisor;
    let rounded = if remainder.abs() * 2 >= divisor {
        quotient + product.signum()
    } else {
        quotient
    };
    i64::try_from(rounded).map_err(|_| MoneyError::Overflow)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn currencies_roundtrip_and_report_exponents() {
        for currency in Currency::ALL {
            assert_eq!(Currency::from_code(currency.code()), Some(*currency));
        }
        assert_eq!(Currency::Try.exponent(), 2);
        assert_eq!(Currency::Jpy.exponent(), 0);
        assert_eq!(Currency::Kwd.exponent(), 3);
        assert_eq!(Currency::from_code("try"), None);
        assert_eq!(Currency::from_code("XXX"), None);
    }

    #[test]
    fn arithmetic_is_checked_and_currency_safe() {
        let a = Money::new(1_999, Currency::Try);
        let b = Money::new(1, Currency::Try);
        assert_eq!(a.checked_add(b).unwrap().amount_minor(), 2_000);
        assert_eq!(a.checked_sub(b).unwrap().amount_minor(), 1_998);
        assert_eq!(a.checked_mul(3).unwrap().amount_minor(), 5_997);
        assert!(matches!(
            a.checked_add(Money::new(1, Currency::Usd)),
            Err(MoneyError::CurrencyMismatch { .. })
        ));
        assert_eq!(
            Money::new(i64::MAX, Currency::Try).checked_add(b),
            Err(MoneyError::Overflow)
        );
        assert_eq!(
            Money::new(i64::MAX, Currency::Try).checked_mul(2),
            Err(MoneyError::Overflow)
        );
    }

    #[test]
    fn display_respects_the_currency_exponent() {
        assert_eq!(Money::new(1_999, Currency::Try).to_string(), "19.99 TRY");
        assert_eq!(Money::new(5, Currency::Usd).to_string(), "0.05 USD");
        assert_eq!(Money::new(1_500, Currency::Jpy).to_string(), "1500 JPY");
        assert_eq!(Money::new(1_234, Currency::Kwd).to_string(), "1.234 KWD");
        assert_eq!(Money::new(-250, Currency::Eur).to_string(), "-2.50 EUR");
    }

    #[test]
    fn parse_accepts_exact_decimals_only() {
        assert_eq!(
            Money::parse("19.99", Currency::Try).unwrap().amount_minor(),
            1_999
        );
        assert_eq!(
            Money::parse("19.9", Currency::Try).unwrap().amount_minor(),
            1_990
        );
        assert_eq!(
            Money::parse("19", Currency::Try).unwrap().amount_minor(),
            1_900
        );
        assert_eq!(
            Money::parse("1500", Currency::Jpy).unwrap().amount_minor(),
            1_500
        );
        assert_eq!(
            Money::parse("1.234", Currency::Kwd).unwrap().amount_minor(),
            1_234
        );
        for bad in ["", ".5", "1.999", "-1", "1,5", "abc", "1.2.3", " 1"] {
            assert!(
                Money::parse(bad, Currency::Try).is_err(),
                "{bad:?} must be rejected"
            );
        }
        assert!(Money::parse("1.5", Currency::Jpy).is_err());
        assert!(Money::parse("99999999999999999999", Currency::Try).is_err());
        assert!(Money::parse("10000000000.01", Currency::Try).is_err());
    }

    #[test]
    fn mul_div_rounds_half_away_from_zero() {
        assert_eq!(mul_div_round(100, 18, 100).unwrap(), 18);
        assert_eq!(mul_div_round(5, 1, 2).unwrap(), 3);
        assert_eq!(mul_div_round(4, 1, 2).unwrap(), 2);
        assert_eq!(mul_div_round(1, 1, 3).unwrap(), 0);
        assert_eq!(mul_div_round(2, 1, 3).unwrap(), 1);
        assert_eq!(mul_div_round(-5, 1, 2).unwrap(), -3);
        assert_eq!(mul_div_round(i64::MAX, 2, 1), Err(MoneyError::Overflow));
    }

    #[test]
    fn serde_uses_minor_units_and_rejects_unknown_currencies() {
        let money = Money::new(1_999, Currency::Try);
        let json = serde_json::to_string(&money).unwrap();
        assert_eq!(json, r#"{"amount_minor":1999,"currency":"TRY"}"#);
        assert_eq!(serde_json::from_str::<Money>(&json).unwrap(), money);
        assert!(serde_json::from_str::<Money>(r#"{"amount_minor":1,"currency":"XXX"}"#).is_err());
        assert!(
            serde_json::from_str::<Money>(r#"{"amount_minor":1,"currency":"TRY","x":1}"#).is_err()
        );
    }

    #[test]
    fn validation_bounds_the_amount() {
        let mut errors = ValidationErrors::new();
        Money::new(MAX_PRICE_MINOR, Currency::Try).validate("price", &mut errors);
        assert!(errors.is_empty());
        Money::new(-1, Currency::Try).validate("price", &mut errors);
        Money::new(MAX_PRICE_MINOR + 1, Currency::Try).validate("price", &mut errors);
        assert_eq!(errors.len(), 2);
    }
}
