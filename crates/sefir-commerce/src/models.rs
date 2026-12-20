//! Request and response types.

use std::fmt;

use sefir::ValidationErrors;
use sefir::prelude::{Schema, Validate};
use sefir::serde_json::{Value, json};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::CommerceError;
use crate::money::{Currency, Money};
use crate::order::OrderStatus;
use crate::payment::PaymentStatus;
use crate::pricing::{Amounts, TaxMode, TaxRate};

/// Largest quantity of one product in a cart line or order line.
pub const MAX_LINE_QUANTITY: u32 = 1_000;
/// Largest number of distinct products in a cart.
pub const MAX_CART_LINES: usize = 100;
/// Largest stock level per product.
pub const MAX_STOCK: i32 = 1_000_000_000;
/// Longest SKU.
pub const MAX_SKU_LEN: usize = 64;

/// A page of results with an opaque cursor for the next page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Paged<T> {
    /// Items in this page.
    pub items: Vec<T>,
    /// Cursor for the next page, or `None` on the last page.
    pub next_cursor: Option<String>,
}

impl<T: Schema> Schema for Paged<T> {
    fn schema() -> Value {
        json!({
            "type": "object",
            "properties": {
                "items": { "type": "array", "items": T::schema() },
                "next_cursor": { "type": ["string", "null"] },
            },
            "required": ["items"],
        })
    }
}

/// Query parameters shared by list endpoints.
#[derive(Debug, Clone, Default, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct ListQuery {
    /// Page size (1 to 100, default 20).
    pub limit: Option<u32>,
    /// Cursor returned by the previous page.
    pub cursor: Option<String>,
}

impl ListQuery {
    /// Converts to the shared pagination type.
    #[must_use]
    pub fn page(&self) -> sefir::PageQuery {
        sefir::PageQuery {
            limit: self.limit,
            cursor: self.cursor.clone(),
        }
    }
}

/// Query parameters for order lists.
#[derive(Debug, Clone, Default, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct OrderListQuery {
    /// Page size (1 to 100, default 20).
    pub limit: Option<u32>,
    /// Cursor returned by the previous page.
    pub cursor: Option<String>,
    /// Only orders in this status.
    pub status: Option<OrderStatus>,
}

impl OrderListQuery {
    /// Converts to the shared pagination type.
    #[must_use]
    pub fn page(&self) -> sefir::PageQuery {
        sefir::PageQuery {
            limit: self.limit,
            cursor: self.cursor.clone(),
        }
    }
}

/// A product as seen by administrators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Schema)]
pub struct Product {
    /// Identifier.
    pub id: Uuid,
    /// Stock keeping unit, unique per shop.
    pub sku: String,
    /// Display name.
    pub name: String,
    /// Long description.
    pub description: String,
    /// Unit price (tax-inclusive or exclusive depending on the shop setting).
    pub price: Money,
    /// Tax rate applied to this product.
    pub tax_rate: TaxRate,
    /// Units physically in stock.
    pub stock_on_hand: i32,
    /// Units held by unpaid orders.
    pub stock_reserved: i32,
    /// Units that can still be sold (`on_hand - reserved`).
    pub available: i32,
    /// Whether the product can be bought.
    pub active: bool,
    /// Creation time (RFC 3339, UTC).
    pub created_at: String,
    /// Last change (RFC 3339, UTC).
    pub updated_at: String,
}

/// A product as seen by shoppers. Exact stock levels are not exposed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Schema)]
pub struct PublicProduct {
    /// Identifier.
    pub id: Uuid,
    /// Stock keeping unit.
    pub sku: String,
    /// Display name.
    pub name: String,
    /// Long description.
    pub description: String,
    /// Unit price.
    pub price: Money,
    /// Tax rate applied to this product.
    pub tax_rate: TaxRate,
    /// Whether at least one unit can be bought right now.
    pub in_stock: bool,
}

impl From<&Product> for PublicProduct {
    fn from(product: &Product) -> Self {
        Self {
            id: product.id,
            sku: product.sku.clone(),
            name: product.name.clone(),
            description: product.description.clone(),
            price: product.price,
            tax_rate: product.tax_rate,
            in_stock: product.available > 0,
        }
    }
}

/// Request body for creating a product.
#[derive(Debug, Clone, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct CreateProduct {
    /// Unique SKU: letters, digits, `-`, `_` and `.`.
    #[validate(length(min = 1, max = 64))]
    pub sku: String,
    /// Display name.
    #[validate(length(min = 1, max = 200))]
    pub name: String,
    /// Optional long description.
    #[validate(length(max = 5000))]
    pub description: Option<String>,
    /// Unit price in the shop currency.
    pub price: Money,
    /// Tax rate; the shop default applies when omitted.
    pub tax_rate: Option<TaxRate>,
    /// Initial stock (default 0).
    #[validate(range(min = 0, max = 1000000000))]
    pub initial_stock: Option<i32>,
}

/// Request body for changing a product. Omitted fields stay unchanged.
#[derive(Debug, Clone, Default, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct UpdateProduct {
    /// New display name.
    #[validate(length(min = 1, max = 200))]
    pub name: Option<String>,
    /// New description.
    #[validate(length(max = 5000))]
    pub description: Option<String>,
    /// New unit price. Orders already placed keep their price.
    pub price: Option<Money>,
    /// New tax rate.
    pub tax_rate: Option<TaxRate>,
    /// Activate or deactivate the product.
    pub active: Option<bool>,
}

/// Request body for changing stock.
#[derive(Debug, Clone, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct AdjustStock {
    /// Units to add (positive) or remove (negative), at most one billion.
    pub delta: i32,
    /// Why the stock changed; written to the application log.
    #[validate(length(max = 200))]
    pub reason: Option<String>,
}

/// Request body for setting a cart quantity.
#[derive(Debug, Clone, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct SetQuantity {
    /// New quantity, 1 to 1000.
    #[validate(range(min = 1, max = 1000))]
    pub quantity: u32,
}

/// A delivery address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct ShippingAddress {
    /// Recipient name.
    #[validate(length(min = 1, max = 120))]
    pub name: String,
    /// First address line.
    #[validate(length(min = 1, max = 200))]
    pub line1: String,
    /// Second address line.
    #[validate(length(max = 200))]
    pub line2: Option<String>,
    /// City.
    #[validate(length(min = 1, max = 100))]
    pub city: String,
    /// Postal code.
    #[validate(length(min = 1, max = 20))]
    pub postal_code: String,
    /// ISO 3166-1 alpha-2 country code in upper case.
    #[validate(length(min = 2, max = 2))]
    pub country: String,
}

/// Request body for checking out.
#[derive(Debug, Clone, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct CheckoutRequest {
    /// Contact email for the order.
    #[validate(email, length(max = 254))]
    pub email: String,
    /// Delivery address.
    pub shipping: ShippingAddress,
}

/// Why a cart line cannot be bought right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LineIssue {
    /// The product was deactivated.
    Inactive,
    /// Less stock is available than the cart asks for.
    InsufficientStock,
}

impl Schema for LineIssue {
    fn schema() -> Value {
        json!({ "type": "string", "enum": ["inactive", "insufficient_stock"] })
    }
}

/// One line of a cart, priced at current prices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Schema)]
pub struct CartLine {
    /// Product identifier.
    pub product_id: Uuid,
    /// Product SKU.
    pub sku: String,
    /// Product name.
    pub name: String,
    /// Quantity in the cart.
    pub quantity: u32,
    /// Current unit price.
    pub unit_price: Money,
    /// Line amounts at the current price.
    pub amounts: Amounts,
    /// Set when the line cannot be bought; such lines are excluded from totals.
    pub issue: Option<LineIssue>,
}

/// The shopper's cart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Schema)]
pub struct Cart {
    /// Cart currency (the shop currency).
    pub currency: Currency,
    /// Whether prices include tax.
    pub tax_mode: TaxMode,
    /// Lines in the cart.
    pub lines: Vec<CartLine>,
    /// Totals of the lines that can be bought.
    pub totals: Amounts,
}

/// One line of an order. Prices are a snapshot taken at checkout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Schema)]
pub struct OrderLine {
    /// Product identifier.
    pub product_id: Uuid,
    /// SKU at the time of purchase.
    pub sku: String,
    /// Name at the time of purchase.
    pub name: String,
    /// Quantity ordered.
    pub quantity: u32,
    /// Unit price at the time of purchase.
    pub unit_price: Money,
    /// Tax rate at the time of purchase.
    pub tax_rate: TaxRate,
    /// Line amounts.
    pub amounts: Amounts,
}

/// A short description of the latest payment attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Schema)]
pub struct PaymentSummary {
    /// Payment identifier.
    pub id: Uuid,
    /// Provider name.
    pub provider: String,
    /// Payment status.
    pub status: PaymentStatus,
}

/// A full order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Schema)]
pub struct Order {
    /// Identifier.
    pub id: Uuid,
    /// Human-readable number such as `ORD-00000042`.
    pub number: String,
    /// Lifecycle status.
    pub status: OrderStatus,
    /// Currency of every amount.
    pub currency: Currency,
    /// Whether prices included tax.
    pub tax_mode: TaxMode,
    /// Order totals.
    pub totals: Amounts,
    /// Order lines.
    pub lines: Vec<OrderLine>,
    /// Contact email.
    pub email: String,
    /// Delivery address.
    pub shipping: ShippingAddress,
    /// When the stock reservation lapses (unpaid orders only).
    pub reservation_expires_at: Option<String>,
    /// A payment was received that cannot be applied; the shop must refund it.
    pub needs_refund: bool,
    /// Latest payment attempt.
    pub payment: Option<PaymentSummary>,
    /// Creation time (RFC 3339, UTC).
    pub created_at: String,
    /// Time the payment was confirmed.
    pub paid_at: Option<String>,
    /// Time the order shipped.
    pub shipped_at: Option<String>,
    /// Time the order was delivered.
    pub delivered_at: Option<String>,
    /// Time the order was cancelled.
    pub cancelled_at: Option<String>,
}

/// A compact order for list views.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Schema)]
pub struct OrderSummary {
    /// Identifier.
    pub id: Uuid,
    /// Human-readable number.
    pub number: String,
    /// Lifecycle status.
    pub status: OrderStatus,
    /// Amount the customer pays.
    pub total: Money,
    /// Total number of units.
    pub item_count: u32,
    /// A payment needs refunding.
    pub needs_refund: bool,
    /// Creation time (RFC 3339, UTC).
    pub created_at: String,
}

/// What `POST /orders/{id}/pay` returns.
#[derive(Clone, Serialize, Schema)]
pub struct PaymentIntentView {
    /// Payment identifier.
    pub payment_id: Uuid,
    /// Provider name.
    pub provider: String,
    /// Provider reference.
    pub provider_ref: String,
    /// Secret the client SDK needs to finish the payment. Shown only once.
    pub client_secret: Option<String>,
    /// Amount that will be charged.
    pub amount: Money,
    /// `true` when the provider never moves real money.
    pub test_mode: bool,
}

impl fmt::Debug for PaymentIntentView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PaymentIntentView")
            .field("payment_id", &self.payment_id)
            .field("provider", &self.provider)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .finish_non_exhaustive()
    }
}

/// What a processed webhook did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookOutcome {
    /// The order is now paid.
    Paid,
    /// A failure was recorded; the customer may retry.
    Recorded,
    /// A payment arrived that cannot be applied and needs a refund.
    RefundRequired,
    /// The event was already processed.
    Duplicate,
    /// The event changed nothing.
    Ignored,
    /// The event refers to a payment this shop does not know.
    Unknown,
}

/// Body returned to the payment provider.
#[derive(Debug, Clone, Serialize, Schema)]
pub struct WebhookAck {
    /// Processing result.
    pub status: String,
}

impl WebhookOutcome {
    /// The stable name returned to the provider.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Paid => "paid",
            Self::Recorded => "recorded",
            Self::RefundRequired => "refund_required",
            Self::Duplicate => "duplicate",
            Self::Ignored => "ignored",
            Self::Unknown => "unknown",
        }
    }
}

fn has_control(text: &str) -> bool {
    text.chars().any(char::is_control)
}

fn run_validation<T: Validate>(
    value: &T,
    extra: impl FnOnce(&mut ValidationErrors),
) -> Result<(), CommerceError> {
    let mut errors = ValidationErrors::new();
    value.validate("", &mut errors);
    extra(&mut errors);
    if errors.is_empty() {
        Ok(())
    } else {
        Err(CommerceError::Validation(errors))
    }
}

impl CreateProduct {
    /// Runs the declarative rules plus the checks the derive cannot express.
    ///
    /// # Errors
    ///
    /// Returns [`CommerceError::Validation`] listing every problem.
    pub fn check(&self, currency: Currency) -> Result<(), CommerceError> {
        run_validation(self, |errors| {
            check_sku(&self.sku, errors);
            if self.name.trim().is_empty() || has_control(&self.name) {
                errors.push(
                    "name",
                    "format",
                    "must contain visible text without control characters",
                );
            }
            if self.price.currency() != currency {
                errors.push("price.currency", "currency", format!("must be {currency}"));
            }
        })
    }
}

impl UpdateProduct {
    /// Runs the declarative rules plus cross-field checks.
    ///
    /// # Errors
    ///
    /// Returns [`CommerceError::Validation`] listing every problem.
    pub fn check(&self, currency: Currency) -> Result<(), CommerceError> {
        run_validation(self, |errors| {
            if self.name.is_none()
                && self.description.is_none()
                && self.price.is_none()
                && self.tax_rate.is_none()
                && self.active.is_none()
            {
                errors.push("", "empty", "at least one field must be provided");
            }
            if let Some(name) = &self.name
                && (name.trim().is_empty() || has_control(name))
            {
                errors.push(
                    "name",
                    "format",
                    "must contain visible text without control characters",
                );
            }
            if let Some(price) = self.price
                && price.currency() != currency
            {
                errors.push("price.currency", "currency", format!("must be {currency}"));
            }
        })
    }
}

impl AdjustStock {
    /// Runs the declarative rules plus bounds on `delta`.
    ///
    /// # Errors
    ///
    /// Returns [`CommerceError::Validation`] listing every problem.
    pub fn check(&self) -> Result<(), CommerceError> {
        run_validation(self, |errors| {
            if self.delta == 0 || self.delta.unsigned_abs() > MAX_STOCK.unsigned_abs() {
                errors.push(
                    "delta",
                    "range",
                    format!("must be non-zero and at most {MAX_STOCK} in size"),
                );
            }
        })
    }
}

impl SetQuantity {
    /// Runs the declarative rules.
    ///
    /// # Errors
    ///
    /// Returns [`CommerceError::Validation`] listing every problem.
    pub fn check(&self) -> Result<(), CommerceError> {
        run_validation(self, |_| {})
    }
}

impl CheckoutRequest {
    /// Runs the declarative rules plus address format checks.
    ///
    /// # Errors
    ///
    /// Returns [`CommerceError::Validation`] listing every problem.
    pub fn check(&self) -> Result<(), CommerceError> {
        run_validation(self, |errors| {
            let address = &self.shipping;
            if !address
                .country
                .bytes()
                .all(|byte| byte.is_ascii_uppercase())
            {
                errors.push(
                    "shipping.country",
                    "format",
                    "must be two upper-case ASCII letters",
                );
            }
            let texts = [
                ("shipping.name", Some(address.name.as_str())),
                ("shipping.line1", Some(address.line1.as_str())),
                ("shipping.line2", address.line2.as_deref()),
                ("shipping.city", Some(address.city.as_str())),
                ("shipping.postal_code", Some(address.postal_code.as_str())),
                ("email", Some(self.email.as_str())),
            ];
            for (field, text) in texts {
                if text.is_some_and(has_control) {
                    errors.push(field, "format", "must not contain control characters");
                }
            }
            for (field, text) in [
                ("shipping.name", address.name.as_str()),
                ("shipping.line1", address.line1.as_str()),
                ("shipping.city", address.city.as_str()),
                ("shipping.postal_code", address.postal_code.as_str()),
            ] {
                if text.trim().is_empty() {
                    errors.push(field, "format", "must not be blank");
                }
            }
        })
    }
}

fn check_sku(sku: &str, errors: &mut ValidationErrors) {
    let valid = !sku.is_empty()
        && sku.len() <= MAX_SKU_LEN
        && sku
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
    if !valid {
        errors.push(
            "sku",
            "format",
            "may contain only letters, digits, '-', '_' and '.'",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address() -> ShippingAddress {
        ShippingAddress {
            name: "Ada Lovelace".to_owned(),
            line1: "1 Analytical St".to_owned(),
            line2: None,
            city: "London".to_owned(),
            postal_code: "N1 9GU".to_owned(),
            country: "GB".to_owned(),
        }
    }

    fn checkout() -> CheckoutRequest {
        CheckoutRequest {
            email: "ada@example.com".to_owned(),
            shipping: address(),
        }
    }

    fn create(sku: &str) -> CreateProduct {
        CreateProduct {
            sku: sku.to_owned(),
            name: "Mug".to_owned(),
            description: None,
            price: Money::new(1_999, Currency::Try),
            tax_rate: None,
            initial_stock: Some(5),
        }
    }

    fn fields(error: CommerceError) -> Vec<String> {
        match error {
            CommerceError::Validation(errors) => {
                errors.errors.into_iter().map(|e| e.field).collect()
            }
            other => panic!("expected validation error, got {other}"),
        }
    }

    #[test]
    fn valid_inputs_pass() {
        assert!(create("MUG-01.a_b").check(Currency::Try).is_ok());
        assert!(checkout().check().is_ok());
        assert!(
            AdjustStock {
                delta: -5,
                reason: None
            }
            .check()
            .is_ok()
        );
        assert!(SetQuantity { quantity: 1_000 }.check().is_ok());
    }

    #[test]
    fn skus_reject_unsafe_characters() {
        for bad in [
            "",
            "has space",
            "semi;colon",
            "quote'",
            "ünï",
            "a/b",
            &"x".repeat(65),
        ] {
            assert!(create(bad).check(Currency::Try).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn product_currency_must_match_the_shop() {
        let mut input = create("A");
        input.price = Money::new(100, Currency::Usd);
        assert_eq!(
            fields(input.check(Currency::Try).unwrap_err()),
            vec!["price.currency"]
        );
    }

    #[test]
    fn product_amounts_are_bounded() {
        let mut input = create("A");
        input.price = Money::new(crate::money::MAX_PRICE_MINOR + 1, Currency::Try);
        assert!(input.check(Currency::Try).is_err());
        input.price = Money::new(-1, Currency::Try);
        assert!(input.check(Currency::Try).is_err());
        let mut stock = create("A");
        stock.initial_stock = Some(-1);
        assert!(stock.check(Currency::Try).is_err());
        stock.initial_stock = Some(MAX_STOCK + 1);
        assert!(stock.check(Currency::Try).is_err());
    }

    #[test]
    fn updates_need_at_least_one_field() {
        assert!(UpdateProduct::default().check(Currency::Try).is_err());
        let update = UpdateProduct {
            active: Some(false),
            ..UpdateProduct::default()
        };
        assert!(update.check(Currency::Try).is_ok());
    }

    #[test]
    fn stock_adjustments_must_be_non_zero_and_bounded() {
        assert!(
            AdjustStock {
                delta: 0,
                reason: None
            }
            .check()
            .is_err()
        );
        assert!(
            AdjustStock {
                delta: i32::MIN,
                reason: None
            }
            .check()
            .is_err()
        );
        assert!(
            AdjustStock {
                delta: MAX_STOCK,
                reason: None
            }
            .check()
            .is_ok()
        );
        assert!(
            AdjustStock {
                delta: -MAX_STOCK,
                reason: None
            }
            .check()
            .is_ok()
        );
    }

    #[test]
    fn quantities_are_bounded() {
        assert!(SetQuantity { quantity: 0 }.check().is_err());
        assert!(SetQuantity { quantity: 1_001 }.check().is_err());
    }

    #[test]
    fn checkout_rejects_bad_addresses_and_control_characters() {
        let mut request = checkout();
        request.shipping.country = "gb".to_owned();
        assert_eq!(
            fields(request.check().unwrap_err()),
            vec!["shipping.country"]
        );
        let mut request = checkout();
        request.shipping.line1 = "evil\r\nBcc: x@y".to_owned();
        assert!(request.check().is_err());
        let mut request = checkout();
        request.shipping.name = "   ".to_owned();
        assert!(request.check().is_err());
        let mut request = checkout();
        request.email = "not-an-email".to_owned();
        assert!(request.check().is_err());
    }

    #[test]
    fn payment_intent_debug_hides_the_client_secret() {
        let view = PaymentIntentView {
            payment_id: Uuid::nil(),
            provider: "mock".to_owned(),
            provider_ref: "ref".to_owned(),
            client_secret: Some("super-secret-value".to_owned()),
            amount: Money::new(1, Currency::Try),
            test_mode: true,
        };
        assert!(!format!("{view:?}").contains("super-secret-value"));
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let result = serde_json::from_str::<SetQuantity>(r#"{"quantity":1,"price":1}"#);
        assert!(result.is_err());
    }
}
