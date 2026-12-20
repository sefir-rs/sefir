//! Errors and their HTTP mapping.

use std::fmt;

use http::StatusCode;
use sefir::sea_orm::{DbErr, SqlErr};
use sefir::{ApiError, DataError, ValidationErrors};

use crate::money::MoneyError;
use crate::order::InvalidTransition;
use crate::payment::PaymentError;

/// Everything the commerce service can fail with.
#[derive(Debug)]
pub enum CommerceError {
    /// Input failed validation.
    Validation(ValidationErrors),
    /// The product does not exist (or is not visible to the caller).
    ProductNotFound,
    /// The order does not exist (or belongs to someone else).
    OrderNotFound,
    /// A webhook refers to a payment this shop has no record of.
    PaymentNotFound,
    /// The SKU is already in use.
    SkuTaken,
    /// Checkout was attempted with an empty cart.
    CartEmpty,
    /// The cart already holds the maximum number of distinct products.
    CartFull,
    /// A product in the cart can no longer be bought.
    ProductUnavailable(String),
    /// Not enough stock for a product.
    OutOfStock(String),
    /// A stock change would leave less on hand than is reserved.
    StockBelowReserved,
    /// The order state machine rejected the change.
    InvalidTransition(InvalidTransition),
    /// The order cannot be paid in its current state.
    OrderNotPayable,
    /// The reservation expired.
    OrderExpired,
    /// The caller lacks the required role.
    Forbidden,
    /// A webhook failed authentication or parsing.
    Webhook(PaymentError),
    /// The payment provider failed or timed out.
    Provider(PaymentError),
    /// Money arithmetic failed.
    Money(MoneyError),
    /// The shop is misconfigured.
    Config(String),
    /// Stored data violates an invariant.
    Corrupt(&'static str),
    /// A request-level error from a shared helper (for example an invalid
    /// pagination cursor), passed through unchanged.
    Api(ApiError),
    /// A database error.
    Database(DbErr),
}

impl fmt::Display for CommerceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation(errors) => write!(f, "{} validation error(s)", errors.len()),
            Self::ProductNotFound => f.write_str("product not found"),
            Self::OrderNotFound => f.write_str("order not found"),
            Self::PaymentNotFound => f.write_str("payment not found"),
            Self::SkuTaken => f.write_str("sku already in use"),
            Self::CartEmpty => f.write_str("cart is empty"),
            Self::CartFull => f.write_str("cart is full"),
            Self::ProductUnavailable(sku) => write!(f, "product {sku} is unavailable"),
            Self::OutOfStock(sku) => write!(f, "product {sku} is out of stock"),
            Self::StockBelowReserved => f.write_str("stock below reserved quantity"),
            Self::InvalidTransition(error) => error.fmt(f),
            Self::OrderNotPayable => f.write_str("order is not payable"),
            Self::OrderExpired => f.write_str("order reservation expired"),
            Self::Forbidden => f.write_str("forbidden"),
            Self::Webhook(error) | Self::Provider(error) => error.fmt(f),
            Self::Money(error) => error.fmt(f),
            Self::Config(reason) => write!(f, "configuration error: {reason}"),
            Self::Corrupt(what) => write!(f, "stored data violates an invariant: {what}"),
            Self::Api(error) => write!(f, "{}", error.code()),
            Self::Database(error) => write!(f, "database error: {error}"),
        }
    }
}

impl std::error::Error for CommerceError {}

impl From<DbErr> for CommerceError {
    fn from(error: DbErr) -> Self {
        Self::Database(error)
    }
}

impl From<DataError> for CommerceError {
    fn from(error: DataError) -> Self {
        match error {
            DataError::SeaOrm(error) => Self::Database(error),
            other => Self::Database(DbErr::Custom(other.to_string())),
        }
    }
}

impl From<ApiError> for CommerceError {
    fn from(error: ApiError) -> Self {
        Self::Api(error)
    }
}

impl From<MoneyError> for CommerceError {
    fn from(error: MoneyError) -> Self {
        Self::Money(error)
    }
}

impl From<InvalidTransition> for CommerceError {
    fn from(error: InvalidTransition) -> Self {
        Self::InvalidTransition(error)
    }
}

impl CommerceError {
    /// Maps a unique-constraint violation to `error`, otherwise wraps the
    /// database error.
    pub(crate) fn unique_or_db(error: DbErr, unique: CommerceError) -> Self {
        if matches!(error.sql_err(), Some(SqlErr::UniqueConstraintViolation(_))) {
            unique
        } else {
            Self::Database(error)
        }
    }
}

impl From<CommerceError> for ApiError {
    fn from(error: CommerceError) -> Self {
        use CommerceError as E;
        let conflict = |code: &str, detail: String| {
            ApiError::new(StatusCode::CONFLICT, code.to_owned(), detail)
        };
        match error {
            E::Validation(errors) => ApiError::validation(errors),
            E::ProductNotFound => ApiError::new(
                StatusCode::NOT_FOUND,
                "product_not_found",
                "The product was not found.",
            ),
            E::OrderNotFound => ApiError::new(
                StatusCode::NOT_FOUND,
                "order_not_found",
                "The order was not found.",
            ),
            E::PaymentNotFound => ApiError::new(
                StatusCode::NOT_FOUND,
                "payment_not_found",
                "No payment matches this event. The provider may retry.",
            ),
            E::SkuTaken => conflict("sku_taken", "That SKU is already in use.".to_owned()),
            E::CartEmpty => conflict("cart_empty", "The cart is empty.".to_owned()),
            E::CartFull => conflict(
                "cart_full",
                "The cart already holds the maximum number of different products.".to_owned(),
            ),
            E::ProductUnavailable(sku) => conflict(
                "product_unavailable",
                format!("Product {sku} is no longer available."),
            ),
            E::OutOfStock(sku) => conflict(
                "out_of_stock",
                format!("Not enough stock for product {sku}."),
            ),
            E::StockBelowReserved => conflict(
                "stock_below_reserved",
                "Stock cannot be lowered below the quantity reserved by open orders.".to_owned(),
            ),
            E::InvalidTransition(error) => conflict("invalid_order_state", error.to_string()),
            E::OrderNotPayable => conflict(
                "order_not_payable",
                "The order is not waiting for payment.".to_owned(),
            ),
            E::OrderExpired => conflict(
                "order_expired",
                "The reservation for this order has expired.".to_owned(),
            ),
            E::Forbidden => ApiError::forbidden("You do not have permission to do that."),
            E::Webhook(PaymentError::Malformed(_)) => ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_webhook",
                "The webhook payload is invalid.",
            ),
            E::Webhook(PaymentError::InvalidSignature | PaymentError::StaleTimestamp) => {
                ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "invalid_signature",
                    "The webhook signature is invalid.",
                )
            }
            E::Webhook(other) => {
                tracing::error!(error = %other, "webhook handling failed");
                ApiError::internal("The webhook could not be processed.")
            }
            E::Provider(error) => {
                tracing::error!(%error, "payment provider call failed");
                ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "payment_provider_error",
                    "The payment provider is unavailable. Please try again.",
                )
            }
            E::Money(MoneyError::CurrencyMismatch { .. }) => ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "currency_mismatch",
                "The amount is not in the shop currency.",
            ),
            E::Money(MoneyError::Overflow | MoneyError::Invalid(_)) => ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "amount_out_of_range",
                "The amount is out of range.",
            ),
            E::Config(reason) => {
                tracing::error!(%reason, "commerce misconfiguration");
                ApiError::internal("The shop is not configured correctly.")
            }
            E::Corrupt(what) => {
                tracing::error!(what, "commerce data invariant violated");
                ApiError::internal("The shop data is inconsistent.")
            }
            E::Api(error) => error,
            E::Database(error) => {
                tracing::error!(%error, "commerce database error");
                ApiError::internal("A database error occurred.")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(error: CommerceError) -> (u16, String) {
        let api = ApiError::from(error);
        (api.status().as_u16(), api.code().to_owned())
    }

    #[test]
    fn errors_map_to_stable_statuses_and_codes() {
        assert_eq!(
            status(CommerceError::ProductNotFound),
            (404, "product_not_found".into())
        );
        assert_eq!(
            status(CommerceError::OrderNotFound),
            (404, "order_not_found".into())
        );
        assert_eq!(
            status(CommerceError::PaymentNotFound),
            (404, "payment_not_found".into())
        );
        assert_eq!(
            status(CommerceError::OutOfStock("A".into())),
            (409, "out_of_stock".into())
        );
        assert_eq!(status(CommerceError::CartEmpty), (409, "cart_empty".into()));
        assert_eq!(status(CommerceError::Forbidden), (403, "forbidden".into()));
        assert_eq!(
            status(CommerceError::Webhook(PaymentError::InvalidSignature)),
            (401, "invalid_signature".into())
        );
        assert_eq!(
            status(CommerceError::Webhook(PaymentError::StaleTimestamp)),
            (401, "invalid_signature".into())
        );
        assert_eq!(
            status(CommerceError::Webhook(PaymentError::Malformed("x".into()))),
            (400, "invalid_webhook".into())
        );
        assert_eq!(
            status(CommerceError::Provider(PaymentError::Provider("x".into()))).0,
            502
        );
        assert_eq!(status(CommerceError::Money(MoneyError::Overflow)).0, 422);
    }

    #[test]
    fn internal_details_never_reach_the_client() {
        for error in [
            CommerceError::Database(DbErr::Custom("password=hunter2 relation secret".into())),
            CommerceError::Config("db url".into()),
            CommerceError::Corrupt("stock row"),
            CommerceError::Provider(PaymentError::Provider("api key sk_live_123".into())),
        ] {
            let problem = ApiError::from(error).problem();
            let text = format!("{problem:?}");
            for secret in ["hunter2", "relation", "db url", "stock row", "sk_live_123"] {
                assert!(!text.contains(secret), "{secret} leaked in {text}");
            }
        }
    }
}
