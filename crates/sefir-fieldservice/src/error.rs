//! Errors and their HTTP mapping.

use std::fmt;

use http::StatusCode;
use sefir::sea_orm::{DbErr, SqlErr};
use sefir::{ApiError, DataError, ValidationErrors};
use sefir_commerce::money::MoneyError;
use sefir_commerce::payment::PaymentError;

use crate::status::InvalidTransition;

/// Everything the field service can fail with.
#[derive(Debug)]
pub enum FieldServiceError {
    /// Input failed validation.
    Validation(ValidationErrors),
    /// The named record does not exist or is not visible to the caller.
    NotFound(&'static str),
    /// The request conflicts with the current state.
    Conflict {
        /// Stable machine-readable code.
        code: &'static str,
        /// Client-safe explanation.
        detail: &'static str,
    },
    /// The work order state machine rejected the change.
    InvalidTransition(InvalidTransition),
    /// The caller lacks the required role.
    Forbidden,
    /// A webhook failed authentication or parsing.
    Webhook(PaymentError),
    /// The payment provider failed or timed out.
    Provider(PaymentError),
    /// Money arithmetic failed.
    Money(MoneyError),
    /// The module is misconfigured.
    Config(String),
    /// Stored data violates an invariant.
    Corrupt(&'static str),
    /// A request-level error from a shared helper, passed through unchanged.
    Api(ApiError),
    /// A database error.
    Database(DbErr),
}

impl fmt::Display for FieldServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation(errors) => write!(f, "{} validation error(s)", errors.len()),
            Self::NotFound(what) => write!(f, "{what} not found"),
            Self::Conflict { code, .. } => write!(f, "conflict: {code}"),
            Self::InvalidTransition(error) => error.fmt(f),
            Self::Forbidden => f.write_str("forbidden"),
            Self::Webhook(error) | Self::Provider(error) => error.fmt(f),
            Self::Money(error) => error.fmt(f),
            Self::Config(reason) => write!(f, "configuration error: {reason}"),
            Self::Corrupt(what) => write!(f, "stored data violates an invariant: {what}"),
            Self::Api(error) => f.write_str(error.code()),
            Self::Database(error) => write!(f, "database error: {error}"),
        }
    }
}

impl std::error::Error for FieldServiceError {}

impl From<DbErr> for FieldServiceError {
    fn from(error: DbErr) -> Self {
        Self::Database(error)
    }
}

impl From<DataError> for FieldServiceError {
    fn from(error: DataError) -> Self {
        match error {
            DataError::SeaOrm(error) => Self::Database(error),
            other => Self::Database(DbErr::Custom(other.to_string())),
        }
    }
}

impl From<ApiError> for FieldServiceError {
    fn from(error: ApiError) -> Self {
        Self::Api(error)
    }
}

impl From<MoneyError> for FieldServiceError {
    fn from(error: MoneyError) -> Self {
        Self::Money(error)
    }
}

impl From<InvalidTransition> for FieldServiceError {
    fn from(error: InvalidTransition) -> Self {
        Self::InvalidTransition(error)
    }
}

impl FieldServiceError {
    /// A `409 Conflict` with a stable code.
    pub(crate) const fn conflict(code: &'static str, detail: &'static str) -> Self {
        Self::Conflict { code, detail }
    }

    /// Maps a unique-constraint violation to `unique`, otherwise wraps the
    /// database error.
    pub(crate) fn unique_or_db(error: DbErr, unique: FieldServiceError) -> Self {
        if matches!(error.sql_err(), Some(SqlErr::UniqueConstraintViolation(_))) {
            unique
        } else {
            Self::Database(error)
        }
    }
}

impl From<FieldServiceError> for ApiError {
    fn from(error: FieldServiceError) -> Self {
        use FieldServiceError as E;
        match error {
            E::Validation(errors) => ApiError::validation(errors),
            E::NotFound(what) => ApiError::new(
                StatusCode::NOT_FOUND,
                format!("{what}_not_found"),
                format!("The {} was not found.", what.replace('_', " ")),
            ),
            E::Conflict { code, detail } => ApiError::new(StatusCode::CONFLICT, code, detail),
            E::InvalidTransition(error) => ApiError::new(
                StatusCode::CONFLICT,
                "invalid_work_order_state",
                error.to_string(),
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
                "The amount is not in the configured currency.",
            ),
            E::Money(MoneyError::Overflow | MoneyError::Invalid(_)) => ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "amount_out_of_range",
                "The amount is out of range.",
            ),
            E::Config(reason) => {
                tracing::error!(%reason, "field service misconfiguration");
                ApiError::internal("The service is not configured correctly.")
            }
            E::Corrupt(what) => {
                tracing::error!(what, "field service data invariant violated");
                ApiError::internal("The service data is inconsistent.")
            }
            E::Api(error) => error,
            E::Database(error) => {
                tracing::error!(%error, "field service database error");
                ApiError::internal("A database error occurred.")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::WorkOrderStatus;

    fn status(error: FieldServiceError) -> (u16, String) {
        let api = ApiError::from(error);
        (api.status().as_u16(), api.code().to_owned())
    }

    #[test]
    fn errors_map_to_stable_statuses_and_codes() {
        assert_eq!(
            status(FieldServiceError::NotFound("work_order")),
            (404, "work_order_not_found".into())
        );
        assert_eq!(
            status(FieldServiceError::conflict("schedule_conflict", "x")),
            (409, "schedule_conflict".into())
        );
        assert_eq!(
            status(FieldServiceError::Forbidden),
            (403, "forbidden".into())
        );
        assert_eq!(
            status(FieldServiceError::Webhook(PaymentError::StaleTimestamp)),
            (401, "invalid_signature".into())
        );
        assert_eq!(
            status(FieldServiceError::Webhook(PaymentError::Malformed(
                "x".into()
            ))),
            (400, "invalid_webhook".into())
        );
        assert_eq!(
            status(FieldServiceError::Provider(PaymentError::Provider(
                "x".into()
            )))
            .0,
            502
        );
        assert_eq!(
            status(FieldServiceError::Money(MoneyError::Overflow)).0,
            422
        );
        let transition = InvalidTransition {
            from: WorkOrderStatus::Completed,
            to: WorkOrderStatus::Requested,
        };
        assert_eq!(
            status(FieldServiceError::InvalidTransition(transition)),
            (409, "invalid_work_order_state".into())
        );
    }

    #[test]
    fn internal_details_never_reach_the_client() {
        for error in [
            FieldServiceError::Database(DbErr::Custom("password=hunter2 relation secret".into())),
            FieldServiceError::Config("db url".into()),
            FieldServiceError::Corrupt("stock row"),
            FieldServiceError::Provider(PaymentError::Provider("api key sk_live_123".into())),
        ] {
            let text = format!("{:?}", ApiError::from(error).problem());
            for secret in ["hunter2", "relation", "db url", "stock row", "sk_live_123"] {
                assert!(!text.contains(secret), "{secret} leaked in {text}");
            }
        }
    }
}
