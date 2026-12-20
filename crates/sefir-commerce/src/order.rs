//! Order lifecycle.

use std::fmt;

use sefir::ValidationErrors;
use sefir::prelude::{Schema, Validate};
use sefir::serde_json::{Value, json};
use serde::{Deserialize, Serialize};

/// The state of an order.
///
/// ```text
/// pending_payment ──► paid ──► shipped ──► delivered
///        │
///        └──► cancelled
/// ```
///
/// Paid orders cannot be cancelled in this version because that requires a
/// refund flow. A payment that arrives for a cancelled order is flagged with
/// `needs_refund` instead of being lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrderStatus {
    /// Stock is reserved and the order waits for a successful payment.
    PendingPayment,
    /// Payment succeeded and stock was committed.
    Paid,
    /// The order left the warehouse.
    Shipped,
    /// The customer received the order.
    Delivered,
    /// The order was cancelled and its reservation released.
    Cancelled,
}

/// An attempted transition that the state machine does not allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidTransition {
    /// Current status.
    pub from: OrderStatus,
    /// Requested status.
    pub to: OrderStatus,
}

impl fmt::Display for InvalidTransition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "an order cannot move from {} to {}", self.from, self.to)
    }
}

impl std::error::Error for InvalidTransition {}

impl OrderStatus {
    /// Every status in lifecycle order.
    pub const ALL: [OrderStatus; 5] = [
        Self::PendingPayment,
        Self::Paid,
        Self::Shipped,
        Self::Delivered,
        Self::Cancelled,
    ];

    /// Stable snake_case name, also used in the database.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PendingPayment => "pending_payment",
            Self::Paid => "paid",
            Self::Shipped => "shipped",
            Self::Delivered => "delivered",
            Self::Cancelled => "cancelled",
        }
    }

    /// Parses the stored name.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|status| status.as_str() == value)
    }

    /// Returns `true` when no further transition is possible.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Delivered | Self::Cancelled)
    }

    /// Returns `true` when the transition is allowed.
    #[must_use]
    pub const fn can_transition_to(self, next: OrderStatus) -> bool {
        matches!(
            (self, next),
            (Self::PendingPayment, Self::Paid | Self::Cancelled)
                | (Self::Paid, Self::Shipped)
                | (Self::Shipped, Self::Delivered)
        )
    }

    /// Validates a transition.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidTransition`] when the state machine forbids it.
    pub fn transition(self, next: OrderStatus) -> Result<OrderStatus, InvalidTransition> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(InvalidTransition {
                from: self,
                to: next,
            })
        }
    }
}

impl fmt::Display for OrderStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Schema for OrderStatus {
    fn schema() -> Value {
        let names: Vec<&str> = Self::ALL.iter().map(|status| status.as_str()).collect();
        json!({ "type": "string", "enum": names })
    }
}

impl Validate for OrderStatus {
    fn validate(&self, _path: &str, _errors: &mut ValidationErrors) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_happy_path_is_allowed() {
        let mut status = OrderStatus::PendingPayment;
        for next in [
            OrderStatus::Paid,
            OrderStatus::Shipped,
            OrderStatus::Delivered,
        ] {
            status = status.transition(next).unwrap();
        }
        assert!(status.is_terminal());
    }

    #[test]
    fn only_pending_orders_can_be_cancelled() {
        assert!(OrderStatus::PendingPayment.can_transition_to(OrderStatus::Cancelled));
        for status in [
            OrderStatus::Paid,
            OrderStatus::Shipped,
            OrderStatus::Delivered,
            OrderStatus::Cancelled,
        ] {
            assert!(
                !status.can_transition_to(OrderStatus::Cancelled),
                "{status}"
            );
        }
    }

    #[test]
    fn exactly_four_transitions_exist() {
        let mut allowed = 0;
        for from in OrderStatus::ALL {
            for to in OrderStatus::ALL {
                if from.can_transition_to(to) {
                    allowed += 1;
                }
            }
        }
        assert_eq!(allowed, 4);
    }

    #[test]
    fn terminal_states_never_move_and_nothing_moves_to_itself() {
        for from in OrderStatus::ALL {
            assert!(!from.can_transition_to(from));
            if from.is_terminal() {
                assert!(
                    OrderStatus::ALL
                        .into_iter()
                        .all(|to| !from.can_transition_to(to))
                );
            }
        }
        assert_eq!(
            OrderStatus::Paid.transition(OrderStatus::PendingPayment),
            Err(InvalidTransition {
                from: OrderStatus::Paid,
                to: OrderStatus::PendingPayment
            })
        );
    }

    #[test]
    fn names_roundtrip() {
        for status in OrderStatus::ALL {
            assert_eq!(OrderStatus::parse(status.as_str()), Some(status));
            let json = serde_json::to_string(&status).unwrap();
            assert_eq!(json, format!("\"{}\"", status.as_str()));
        }
        assert_eq!(OrderStatus::parse("PAID"), None);
    }
}
