//! Tax rates and line pricing.
//!
//! Every calculation uses integer minor units and rounds half away from zero.
//! Rounding happens once per line, and order totals are the sum of the rounded
//! lines, so the numbers on an invoice always add up.

use sefir::ValidationErrors;
use sefir::prelude::{Schema, Validate};
use sefir::serde_json::{Value, json};
use serde::{Deserialize, Serialize};

use crate::money::{Currency, Money, MoneyError, mul_div_round};

/// Highest accepted tax rate: 100 % expressed in basis points.
pub const MAX_TAX_RATE_BPS: u32 = 10_000;

/// A tax rate in basis points (1 bp = 0.01 %). 20 % is `2000`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct TaxRate(u16);

impl TaxRate {
    /// No tax.
    pub const ZERO: TaxRate = TaxRate(0);

    /// Creates a rate from basis points.
    ///
    /// # Errors
    ///
    /// Returns [`MoneyError::Invalid`] above [`MAX_TAX_RATE_BPS`].
    pub fn from_bps(bps: u32) -> Result<Self, MoneyError> {
        if bps > MAX_TAX_RATE_BPS {
            return Err(MoneyError::Invalid(format!(
                "tax rate must be at most {MAX_TAX_RATE_BPS} basis points"
            )));
        }
        u16::try_from(bps)
            .map(TaxRate)
            .map_err(|_| MoneyError::Overflow)
    }

    /// The rate in basis points.
    #[must_use]
    pub const fn bps(self) -> u32 {
        self.0 as u32
    }
}

impl<'de> Deserialize<'de> for TaxRate {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bps = u32::deserialize(deserializer)?;
        TaxRate::from_bps(bps).map_err(serde::de::Error::custom)
    }
}

impl Schema for TaxRate {
    fn schema() -> Value {
        json!({
            "type": "integer",
            "minimum": 0,
            "maximum": MAX_TAX_RATE_BPS,
            "description": "Tax rate in basis points (2000 = 20%)",
        })
    }
}

impl Validate for TaxRate {
    fn validate(&self, _path: &str, _errors: &mut ValidationErrors) {}
}

/// Whether listed prices already contain tax.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaxMode {
    /// The listed price is the amount the customer pays; tax is extracted.
    Inclusive,
    /// Tax is added on top of the listed price.
    Exclusive,
}

impl TaxMode {
    /// Stable lowercase name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inclusive => "inclusive",
            Self::Exclusive => "exclusive",
        }
    }

    /// Maps the stored boolean `prices_include_tax`.
    #[must_use]
    pub const fn from_includes_tax(includes_tax: bool) -> Self {
        if includes_tax {
            Self::Inclusive
        } else {
            Self::Exclusive
        }
    }

    /// Returns `true` for [`TaxMode::Inclusive`].
    #[must_use]
    pub const fn includes_tax(self) -> bool {
        matches!(self, Self::Inclusive)
    }
}

impl Schema for TaxMode {
    fn schema() -> Value {
        json!({ "type": "string", "enum": ["inclusive", "exclusive"] })
    }
}

impl Validate for TaxMode {
    fn validate(&self, _path: &str, _errors: &mut ValidationErrors) {}
}

/// Net, tax and gross amounts of a priced line or order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Schema)]
pub struct Amounts {
    /// Amount before tax.
    pub net: Money,
    /// Tax amount.
    pub tax: Money,
    /// Amount the customer pays (`net + tax`).
    pub gross: Money,
}

impl Amounts {
    /// All-zero amounts in `currency`.
    #[must_use]
    pub const fn zero(currency: Currency) -> Self {
        Self {
            net: Money::zero(currency),
            tax: Money::zero(currency),
            gross: Money::zero(currency),
        }
    }

    /// Adds another set of amounts.
    ///
    /// # Errors
    ///
    /// Returns a [`MoneyError`] on currency mismatch or overflow.
    pub fn checked_add(self, other: Amounts) -> Result<Amounts, MoneyError> {
        Ok(Amounts {
            net: self.net.checked_add(other.net)?,
            tax: self.tax.checked_add(other.tax)?,
            gross: self.gross.checked_add(other.gross)?,
        })
    }
}

/// Prices `quantity` units at `unit_price`.
///
/// # Errors
///
/// Returns a [`MoneyError`] on overflow.
pub fn price_line(
    unit_price: Money,
    quantity: u32,
    rate: TaxRate,
    mode: TaxMode,
) -> Result<Amounts, MoneyError> {
    let listed = unit_price.checked_mul(i64::from(quantity))?;
    let currency = unit_price.currency();
    let bps = i64::from(rate.bps());
    let basis = i64::from(MAX_TAX_RATE_BPS);
    match mode {
        TaxMode::Inclusive => {
            let net = mul_div_round(listed.amount_minor(), basis, basis + bps)?;
            let gross = listed.amount_minor();
            Ok(Amounts {
                net: Money::new(net, currency),
                tax: Money::new(gross - net, currency),
                gross: listed,
            })
        }
        TaxMode::Exclusive => {
            let net = listed.amount_minor();
            let tax = mul_div_round(net, bps, basis)?;
            let gross = net.checked_add(tax).ok_or(MoneyError::Overflow)?;
            Ok(Amounts {
                net: listed,
                tax: Money::new(tax, currency),
                gross: Money::new(gross, currency),
            })
        }
    }
}

/// Sums priced lines into order totals.
///
/// # Errors
///
/// Returns a [`MoneyError`] on currency mismatch or overflow.
pub fn sum_lines(
    lines: impl IntoIterator<Item = Amounts>,
    currency: Currency,
) -> Result<Amounts, MoneyError> {
    lines
        .into_iter()
        .try_fold(Amounts::zero(currency), Amounts::checked_add)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn try_money(minor: i64) -> Money {
        Money::new(minor, Currency::Try)
    }

    #[test]
    fn rate_bounds_and_serde() {
        assert_eq!(TaxRate::from_bps(2_000).unwrap().bps(), 2_000);
        assert!(TaxRate::from_bps(10_000).is_ok());
        assert!(TaxRate::from_bps(10_001).is_err());
        assert_eq!(
            serde_json::to_string(&TaxRate::from_bps(800).unwrap()).unwrap(),
            "800"
        );
        assert!(serde_json::from_str::<TaxRate>("20000").is_err());
        assert!(serde_json::from_str::<TaxRate>("-1").is_err());
    }

    #[test]
    fn inclusive_pricing_extracts_tax() {
        // 120.00 TRY with 20 % VAT included: net 100.00, tax 20.00.
        let line = price_line(
            try_money(12_000),
            1,
            TaxRate::from_bps(2_000).unwrap(),
            TaxMode::Inclusive,
        )
        .unwrap();
        assert_eq!(line.net.amount_minor(), 10_000);
        assert_eq!(line.tax.amount_minor(), 2_000);
        assert_eq!(line.gross.amount_minor(), 12_000);
    }

    #[test]
    fn exclusive_pricing_adds_tax() {
        let line = price_line(
            try_money(10_000),
            3,
            TaxRate::from_bps(1_800).unwrap(),
            TaxMode::Exclusive,
        )
        .unwrap();
        assert_eq!(line.net.amount_minor(), 30_000);
        assert_eq!(line.tax.amount_minor(), 5_400);
        assert_eq!(line.gross.amount_minor(), 35_400);
    }

    #[test]
    fn rounding_is_half_away_from_zero_and_lines_add_up() {
        // 9.99 inclusive at 18 %: net = 999 * 10000 / 11800 = 846.61 -> 847.
        let line = price_line(
            try_money(999),
            1,
            TaxRate::from_bps(1_800).unwrap(),
            TaxMode::Inclusive,
        )
        .unwrap();
        assert_eq!(line.net.amount_minor(), 847);
        assert_eq!(line.tax.amount_minor(), 152);
        assert_eq!(
            line.net.amount_minor() + line.tax.amount_minor(),
            line.gross.amount_minor()
        );
    }

    #[test]
    fn zero_rate_has_no_tax_in_either_mode() {
        for mode in [TaxMode::Inclusive, TaxMode::Exclusive] {
            let line = price_line(try_money(1_234), 2, TaxRate::ZERO, mode).unwrap();
            assert_eq!(line.tax.amount_minor(), 0);
            assert_eq!(line.net, line.gross);
            assert_eq!(line.gross.amount_minor(), 2_468);
        }
    }

    #[test]
    fn totals_sum_the_rounded_lines() {
        let rate = TaxRate::from_bps(1_800).unwrap();
        let a = price_line(try_money(999), 1, rate, TaxMode::Inclusive).unwrap();
        let b = price_line(try_money(1_000), 2, rate, TaxMode::Exclusive).unwrap();
        let total = sum_lines([a, b], Currency::Try).unwrap();
        assert_eq!(
            total.gross.amount_minor(),
            a.gross.amount_minor() + b.gross.amount_minor()
        );
        assert_eq!(
            total.net.amount_minor() + total.tax.amount_minor(),
            total.gross.amount_minor()
        );
        assert!(sum_lines([a], Currency::Usd).is_err());
    }

    #[test]
    fn overflow_is_reported_not_wrapped() {
        let huge = Money::new(crate::money::MAX_PRICE_MINOR, Currency::Try);
        assert!(price_line(huge, u32::MAX, TaxRate::ZERO, TaxMode::Exclusive).is_err());
        assert!(
            price_line(
                Money::new(i64::MAX, Currency::Try),
                2,
                TaxRate::ZERO,
                TaxMode::Exclusive
            )
            .is_err()
        );
        assert!(price_line(huge, 1_000, TaxRate::ZERO, TaxMode::Exclusive).is_ok());
    }

    #[test]
    fn the_documented_limits_can_never_overflow() {
        use crate::models::{MAX_CART_LINES, MAX_LINE_QUANTITY};
        let max_tax = TaxRate::from_bps(10_000).unwrap();
        let line = price_line(
            Money::new(crate::money::MAX_PRICE_MINOR, Currency::Try),
            MAX_LINE_QUANTITY,
            max_tax,
            TaxMode::Exclusive,
        )
        .unwrap();
        let lines = std::iter::repeat_n(line, MAX_CART_LINES);
        let total = sum_lines(lines, Currency::Try).unwrap();
        assert!(total.gross.amount_minor() > 0);
    }

    #[test]
    fn zero_decimal_currency_is_exact() {
        let line = price_line(
            Money::new(1_180, Currency::Jpy),
            1,
            TaxRate::from_bps(1_000).unwrap(),
            TaxMode::Inclusive,
        )
        .unwrap();
        assert_eq!(line.net.amount_minor(), 1_073);
        assert_eq!(line.tax.amount_minor(), 107);
    }
}
