//! Service configuration.

use std::time::Duration;

use sefir_commerce::money::Currency;
use sefir_commerce::pricing::{TaxMode, TaxRate};

use crate::error::FieldServiceError;

/// Settings for the field service module.
#[derive(Debug, Clone)]
pub struct FieldServiceConfig {
    /// Currency of every quote and invoice.
    pub currency: Currency,
    /// Whether quoted prices include tax.
    pub tax_mode: TaxMode,
    /// Tax rate for lines created without one.
    pub default_tax_rate: TaxRate,
    /// Role that dispatches work and manages catalog, technicians and billing.
    pub admin_role: String,
    /// Role carried by technician accounts.
    pub technician_role: String,
    /// How long a quote stays valid when the request does not say.
    pub quote_validity: Duration,
    /// How far an invoice may exceed the accepted quote, in basis points.
    pub max_invoice_overrun_bps: u32,
    /// How long a shared position is shown after the last update.
    pub location_ttl: Duration,
    /// Average speed used for travel time estimates.
    pub assumed_speed_kmh: u32,
    /// The shop's UTC offset in minutes, used to interpret calendar days.
    pub utc_offset_minutes: i32,
    /// Most open work orders one customer may have at once.
    pub max_open_work_orders: u32,
    /// Upper bound for a payment provider call.
    pub provider_timeout: Duration,
}

impl FieldServiceConfig {
    /// Defaults: tax-inclusive, no default tax, 14-day quotes, 10 % invoice
    /// tolerance, positions shown for 15 minutes, 40 km/h, UTC, 20 open orders.
    #[must_use]
    pub fn new(currency: Currency) -> Self {
        Self {
            currency,
            tax_mode: TaxMode::Inclusive,
            default_tax_rate: TaxRate::ZERO,
            admin_role: "admin".to_owned(),
            technician_role: "technician".to_owned(),
            quote_validity: Duration::from_secs(14 * 24 * 60 * 60),
            max_invoice_overrun_bps: 1_000,
            location_ttl: Duration::from_secs(15 * 60),
            assumed_speed_kmh: 40,
            utc_offset_minutes: 0,
            max_open_work_orders: 20,
            provider_timeout: Duration::from_secs(10),
        }
    }

    /// Sets whether quoted prices include tax.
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

    /// Sets the administrator role name.
    #[must_use]
    pub fn admin_role(mut self, role: impl Into<String>) -> Self {
        self.admin_role = role.into();
        self
    }

    /// Sets the technician role name.
    #[must_use]
    pub fn technician_role(mut self, role: impl Into<String>) -> Self {
        self.technician_role = role.into();
        self
    }

    /// Sets the shop's UTC offset in minutes (for example `180` for Turkey).
    #[must_use]
    pub fn utc_offset_minutes(mut self, minutes: i32) -> Self {
        self.utc_offset_minutes = minutes;
        self
    }

    /// Sets how long a shared position is shown.
    #[must_use]
    pub fn location_ttl(mut self, ttl: Duration) -> Self {
        self.location_ttl = ttl;
        self
    }

    /// Sets the invoice tolerance in basis points.
    #[must_use]
    pub fn max_invoice_overrun_bps(mut self, bps: u32) -> Self {
        self.max_invoice_overrun_bps = bps;
        self
    }

    /// Checks the settings.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::Config`] for out-of-range values.
    pub fn validate(&self) -> Result<(), FieldServiceError> {
        let bad = |reason: &str| Err(FieldServiceError::Config(reason.to_owned()));
        let role_ok = |role: &str| !role.trim().is_empty() && role.len() <= 64;
        if !role_ok(&self.admin_role) || !role_ok(&self.technician_role) {
            return bad("role names must be 1 to 64 characters");
        }
        if self.admin_role == self.technician_role {
            return bad("admin_role and technician_role must differ");
        }
        if !(60..=365 * 24 * 60 * 60).contains(&self.quote_validity.as_secs()) {
            return bad("quote_validity must be between 1 minute and 365 days");
        }
        if self.max_invoice_overrun_bps > 10_000 {
            return bad("max_invoice_overrun_bps must be at most 10000");
        }
        if !(60..=24 * 60 * 60).contains(&self.location_ttl.as_secs()) {
            return bad("location_ttl must be between 1 minute and 24 hours");
        }
        if !(1..=200).contains(&self.assumed_speed_kmh) {
            return bad("assumed_speed_kmh must be between 1 and 200");
        }
        if !(-14 * 60..=14 * 60).contains(&self.utc_offset_minutes) {
            return bad("utc_offset_minutes must be between -840 and 840");
        }
        if !(1..=1_000).contains(&self.max_open_work_orders) {
            return bad("max_open_work_orders must be between 1 and 1000");
        }
        if !(1..=60).contains(&self.provider_timeout.as_secs()) {
            return bad("provider_timeout must be between 1 and 60 seconds");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid_and_bounds_are_enforced() {
        let base = FieldServiceConfig::new(Currency::Try);
        assert!(base.validate().is_ok());
        assert!(base.clone().admin_role("technician").validate().is_err());
        assert!(base.clone().admin_role(" ").validate().is_err());
        assert!(base.clone().utc_offset_minutes(841).validate().is_err());
        assert!(base.clone().utc_offset_minutes(-841).validate().is_err());
        assert!(base.clone().utc_offset_minutes(180).validate().is_ok());
        assert!(
            base.clone()
                .max_invoice_overrun_bps(10_001)
                .validate()
                .is_err()
        );
        assert!(
            base.clone()
                .location_ttl(Duration::from_secs(30))
                .validate()
                .is_err()
        );
        let mut speed = base.clone();
        speed.assumed_speed_kmh = 0;
        assert!(speed.validate().is_err());
        let mut open = base;
        open.max_open_work_orders = 0;
        assert!(open.validate().is_err());
    }
}
