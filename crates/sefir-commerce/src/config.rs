//! Shop configuration.

use std::time::Duration;

use crate::error::CommerceError;
use crate::money::Currency;
use crate::pricing::{TaxMode, TaxRate};

/// Settings that apply to the whole shop.
///
/// A shop sells in one [`Currency`]; the [`Money`](crate::money::Money) type
/// still carries the currency so mixing amounts is a compile-time-visible,
/// run-time-checked error.
#[derive(Debug, Clone)]
pub struct CommerceConfig {
    /// The shop currency. Products must be priced in it.
    pub currency: Currency,
    /// Whether listed prices include tax.
    pub tax_mode: TaxMode,
    /// Tax rate for products created without an explicit rate.
    pub default_tax_rate: TaxRate,
    /// How long unpaid orders keep their stock reserved.
    pub reservation_ttl: Duration,
    /// Upper bound for a payment provider call.
    pub provider_timeout: Duration,
    /// Role that may manage the catalog, stock, and every order.
    pub admin_role: String,
}

impl CommerceConfig {
    /// Defaults: tax-inclusive prices, no default tax, 30-minute reservations,
    /// 10-second provider timeout, and the `admin` role.
    #[must_use]
    pub fn new(currency: Currency) -> Self {
        Self {
            currency,
            tax_mode: TaxMode::Inclusive,
            default_tax_rate: TaxRate::ZERO,
            reservation_ttl: Duration::from_secs(30 * 60),
            provider_timeout: Duration::from_secs(10),
            admin_role: "admin".to_owned(),
        }
    }

    /// Sets whether prices include tax.
    #[must_use]
    pub fn tax_mode(mut self, mode: TaxMode) -> Self {
        self.tax_mode = mode;
        self
    }

    /// Sets the default tax rate.
    #[must_use]
    pub fn default_tax_rate(mut self, rate: TaxRate) -> Self {
        self.default_tax_rate = rate;
        self
    }

    /// Sets the reservation lifetime (1 minute to 24 hours).
    #[must_use]
    pub fn reservation_ttl(mut self, ttl: Duration) -> Self {
        self.reservation_ttl = ttl;
        self
    }

    /// Sets the provider timeout (1 to 60 seconds).
    #[must_use]
    pub fn provider_timeout(mut self, timeout: Duration) -> Self {
        self.provider_timeout = timeout;
        self
    }

    /// Sets the administrator role name.
    #[must_use]
    pub fn admin_role(mut self, role: impl Into<String>) -> Self {
        self.admin_role = role.into();
        self
    }

    /// Checks the settings.
    ///
    /// # Errors
    ///
    /// Returns [`CommerceError::Config`] for out-of-range values.
    pub fn validate(&self) -> Result<(), CommerceError> {
        let ttl = self.reservation_ttl.as_secs();
        if !(60..=24 * 60 * 60).contains(&ttl) {
            return Err(CommerceError::Config(
                "reservation_ttl must be between 1 minute and 24 hours".to_owned(),
            ));
        }
        let timeout = self.provider_timeout.as_secs();
        if !(1..=60).contains(&timeout) {
            return Err(CommerceError::Config(
                "provider_timeout must be between 1 and 60 seconds".to_owned(),
            ));
        }
        if self.admin_role.trim().is_empty() || self.admin_role.len() > 64 {
            return Err(CommerceError::Config(
                "admin_role must be 1 to 64 characters".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid_and_bounds_are_enforced() {
        assert!(CommerceConfig::new(Currency::Try).validate().is_ok());
        let base = CommerceConfig::new(Currency::Try);
        assert!(
            base.clone()
                .reservation_ttl(Duration::from_secs(59))
                .validate()
                .is_err()
        );
        assert!(
            base.clone()
                .reservation_ttl(Duration::from_secs(86_401))
                .validate()
                .is_err()
        );
        assert!(
            base.clone()
                .provider_timeout(Duration::from_secs(0))
                .validate()
                .is_err()
        );
        assert!(
            base.clone()
                .provider_timeout(Duration::from_secs(61))
                .validate()
                .is_err()
        );
        assert!(base.admin_role("  ").validate().is_err());
    }
}
