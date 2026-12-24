//! Closed sets of values and the work order state machine.

use crate::enums::string_enum;

string_enum! {
    /// Where a work order is in its life.
    ///
    /// ```text
    /// requested ──► quoted ──► approved ──► scheduled ──► in_progress ──► completed
    ///     ▲            │           │            │  ▲
    ///     └────────────┘           │            └──┘ (unschedule returns to approved)
    ///  (quote rejected)            ▼
    ///  requested, quoted, approved and scheduled can all move to `cancelled`
    /// ```
    pub enum WorkOrderStatus {
        /// The customer asked for service and waits for a quote.
        Requested => "requested",
        /// A quote was sent and waits for the customer.
        Quoted => "quoted",
        /// The customer accepted the quote.
        Approved => "approved",
        /// A technician and time window are set.
        Scheduled => "scheduled",
        /// The technician arrived and started.
        InProgress => "in_progress",
        /// The work is done.
        Completed => "completed",
        /// The order was cancelled.
        Cancelled => "cancelled",
    }
}

impl WorkOrderStatus {
    /// Returns `true` when the transition is allowed.
    #[must_use]
    pub const fn can_transition_to(self, next: WorkOrderStatus) -> bool {
        use WorkOrderStatus::{
            Approved, Cancelled, Completed, InProgress, Quoted, Requested, Scheduled,
        };
        matches!(
            (self, next),
            (Requested, Quoted | Cancelled)
                | (Quoted, Approved | Requested | Cancelled)
                | (Approved, Scheduled | Cancelled)
                | (Scheduled, Approved | InProgress | Cancelled)
                | (InProgress, Completed)
        )
    }

    /// Returns `true` when no further transition is possible.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Cancelled)
    }

    /// Returns `true` while the order still counts as open for limits.
    #[must_use]
    pub const fn is_open(self) -> bool {
        !self.is_terminal()
    }

    /// Validates a transition.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidTransition`] when the state machine forbids it.
    pub fn transition(self, next: WorkOrderStatus) -> Result<WorkOrderStatus, InvalidTransition> {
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

/// A transition the state machine does not allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidTransition {
    /// Current status.
    pub from: WorkOrderStatus,
    /// Requested status.
    pub to: WorkOrderStatus,
}

impl std::fmt::Display for InvalidTransition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "a work order cannot move from {} to {}",
            self.from, self.to
        )
    }
}

impl std::error::Error for InvalidTransition {}

string_enum! {
    /// How urgent a request is.
    pub enum Priority {
        /// Can wait.
        Low => "low",
        /// The default.
        Normal => "normal",
        /// Needs attention first.
        Urgent => "urgent",
    }
}

string_enum! {
    /// What a quote or invoice line charges for.
    pub enum LineKind {
        /// Time spent working.
        Labor => "labor",
        /// Materials and parts.
        Part => "part",
        /// Call-out, travel, or other fees.
        Fee => "fee",
    }
}

string_enum! {
    /// The state of a quote.
    pub enum QuoteStatus {
        /// Sent and waiting for the customer.
        Sent => "sent",
        /// The customer accepted it.
        Accepted => "accepted",
        /// The customer rejected it.
        Rejected => "rejected",
        /// Replaced by a newer quote.
        Superseded => "superseded",
    }
}

string_enum! {
    /// The state of an invoice.
    pub enum InvoiceStatus {
        /// Waiting for payment.
        Issued => "issued",
        /// Paid in full.
        Paid => "paid",
        /// Cancelled before payment.
        Void => "void",
    }
}

string_enum! {
    /// The state of a warranty claim.
    pub enum ClaimStatus {
        /// Waiting for a decision.
        Open => "open",
        /// Accepted; a follow-up visit was created.
        Accepted => "accepted",
        /// Rejected.
        Rejected => "rejected",
    }
}

string_enum! {
    /// A technician's location sharing preference.
    pub enum SharingMode {
        /// Share only for work orders the technician grants, and only while
        /// travelling to them. This is the default.
        PerOrder => "per_order",
        /// Never share. Existing grants are deleted.
        Blocked => "blocked",
    }
}

string_enum! {
    /// Where the technician is relative to a job. Always visible, even when
    /// location sharing is off.
    pub enum Presence {
        /// No technician is assigned yet.
        Unassigned => "unassigned",
        /// A technician is booked but has not left.
        Scheduled => "scheduled",
        /// The technician is travelling to the site.
        EnRoute => "en_route",
        /// The technician is at the site and working.
        OnSite => "on_site",
        /// The visit is over.
        Finished => "finished",
    }
}

impl Presence {
    /// Derives presence from stored facts.
    #[must_use]
    pub const fn derive(status: WorkOrderStatus, has_technician: bool, en_route: bool) -> Self {
        match status {
            WorkOrderStatus::InProgress => Self::OnSite,
            WorkOrderStatus::Completed => Self::Finished,
            WorkOrderStatus::Scheduled if en_route => Self::EnRoute,
            WorkOrderStatus::Scheduled => Self::Scheduled,
            _ if has_technician && !matches!(status, WorkOrderStatus::Cancelled) => Self::Scheduled,
            _ => Self::Unassigned,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_happy_path_is_allowed() {
        let mut status = WorkOrderStatus::Requested;
        for next in [
            WorkOrderStatus::Quoted,
            WorkOrderStatus::Approved,
            WorkOrderStatus::Scheduled,
            WorkOrderStatus::InProgress,
            WorkOrderStatus::Completed,
        ] {
            status = status.transition(next).unwrap();
        }
        assert!(status.is_terminal());
    }

    #[test]
    fn exactly_eleven_transitions_exist() {
        let mut allowed = 0;
        for from in WorkOrderStatus::ALL {
            for to in WorkOrderStatus::ALL {
                if from.can_transition_to(*to) {
                    allowed += 1;
                }
            }
        }
        assert_eq!(allowed, 11);
    }

    #[test]
    fn terminal_states_never_move_and_nothing_moves_to_itself() {
        for from in WorkOrderStatus::ALL {
            assert!(!from.can_transition_to(*from));
            if from.is_terminal() {
                assert!(
                    WorkOrderStatus::ALL
                        .iter()
                        .all(|to| !from.can_transition_to(*to)),
                    "{from}"
                );
            }
        }
    }

    #[test]
    fn work_in_progress_cannot_be_cancelled_or_rewound() {
        assert!(!WorkOrderStatus::InProgress.can_transition_to(WorkOrderStatus::Cancelled));
        assert!(!WorkOrderStatus::InProgress.can_transition_to(WorkOrderStatus::Scheduled));
        assert!(!WorkOrderStatus::Completed.can_transition_to(WorkOrderStatus::Requested));
        assert!(WorkOrderStatus::Scheduled.can_transition_to(WorkOrderStatus::Cancelled));
        assert!(WorkOrderStatus::Scheduled.can_transition_to(WorkOrderStatus::Approved));
    }

    #[test]
    fn presence_follows_the_visit() {
        use WorkOrderStatus::*;
        assert_eq!(
            Presence::derive(Requested, false, false),
            Presence::Unassigned
        );
        assert_eq!(
            Presence::derive(Approved, false, false),
            Presence::Unassigned
        );
        assert_eq!(
            Presence::derive(Scheduled, true, false),
            Presence::Scheduled
        );
        assert_eq!(Presence::derive(Scheduled, true, true), Presence::EnRoute);
        assert_eq!(Presence::derive(InProgress, true, true), Presence::OnSite);
        assert_eq!(Presence::derive(Completed, true, true), Presence::Finished);
        assert_eq!(
            Presence::derive(Cancelled, true, true),
            Presence::Unassigned
        );
    }

    #[test]
    fn names_are_stable() {
        assert_eq!(WorkOrderStatus::InProgress.as_str(), "in_progress");
        assert_eq!(SharingMode::PerOrder.as_str(), "per_order");
        assert_eq!(Presence::EnRoute.as_str(), "en_route");
        assert_eq!(SharingMode::parse("blocked"), Some(SharingMode::Blocked));
    }
}
