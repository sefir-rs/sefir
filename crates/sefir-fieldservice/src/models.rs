//! Request and response types.

use sefir::ValidationErrors;
use sefir::prelude::{Schema, Validate};
use sefir_commerce::money::{Currency, Money};
use sefir_commerce::pricing::{Amounts, TaxRate};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::FieldServiceError;
use crate::geo::GeoPoint;
use crate::status::{
    ClaimStatus, InvoiceStatus, LineKind, Presence, Priority, QuoteStatus, SharingMode,
    WorkOrderStatus,
};

pub use sefir_commerce::models::{Paged, PaymentIntentView, PaymentSummary};

/// Most lines on one quote or invoice.
pub const MAX_DOC_LINES: usize = 50;
/// Largest quantity on one line.
pub const MAX_LINE_QUANTITY: u32 = 1_000;
/// Longest accepted work order window in minutes.
pub const MAX_WINDOW_MINUTES: i64 = 12 * 60;

// ---------------------------------------------------------------- validation

pub(crate) fn run_validation<T: Validate>(
    value: &T,
    extra: impl FnOnce(&mut ValidationErrors),
) -> Result<(), FieldServiceError> {
    let mut errors = ValidationErrors::new();
    value.validate("", &mut errors);
    extra(&mut errors);
    if errors.is_empty() {
        Ok(())
    } else {
        Err(FieldServiceError::Validation(errors))
    }
}

/// Text that is not blank and has no control characters. Multi-line fields may
/// contain line breaks and tabs.
pub(crate) fn check_text(errors: &mut ValidationErrors, field: &str, text: &str, multiline: bool) {
    let bad_control = text
        .chars()
        .any(|ch| ch.is_control() && !(multiline && matches!(ch, '\n' | '\r' | '\t')));
    if text.trim().is_empty() {
        errors.push(field, "format", "must not be blank");
    } else if bad_control {
        errors.push(field, "format", "must not contain control characters");
    }
}

pub(crate) fn check_phone(errors: &mut ValidationErrors, field: &str, phone: &str) {
    let ok = (5..=32).contains(&phone.len())
        && phone
            .chars()
            .all(|ch| ch.is_ascii_digit() || matches!(ch, '+' | '-' | ' ' | '(' | ')'))
        && phone.chars().filter(char::is_ascii_digit).count() >= 5;
    if !ok {
        errors.push(
            field,
            "format",
            "must be a phone number of 5 to 32 characters",
        );
    }
}

// ------------------------------------------------------------------ catalog

/// A service the company offers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Schema)]
pub struct ServiceItem {
    /// Identifier.
    pub id: Uuid,
    /// Display name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Typical price, used to prefill quotes.
    pub default_price: Money,
    /// Tax rate applied by default.
    pub tax_rate: TaxRate,
    /// Typical visit length in minutes.
    pub duration_minutes: u32,
    /// Days of warranty after completion.
    pub warranty_days: u32,
    /// Whether customers can request it.
    pub active: bool,
    /// Creation time (RFC 3339, UTC).
    pub created_at: String,
}

/// Request body for creating a service.
#[derive(Debug, Clone, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct CreateService {
    /// Display name.
    #[validate(length(min = 1, max = 120))]
    pub name: String,
    /// Description.
    #[validate(length(max = 2000))]
    pub description: Option<String>,
    /// Typical price in the configured currency.
    pub default_price: Money,
    /// Tax rate; the configured default applies when omitted.
    pub tax_rate: Option<TaxRate>,
    /// Typical visit length in minutes (15 to 720).
    #[validate(range(min = 15, max = 720))]
    pub duration_minutes: u32,
    /// Days of warranty after completion (0 to 3650, default 0).
    #[validate(range(min = 0, max = 3650))]
    pub warranty_days: Option<u32>,
}

/// Request body for changing a service. Omitted fields stay unchanged.
#[derive(Debug, Clone, Default, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct UpdateService {
    /// New name.
    #[validate(length(min = 1, max = 120))]
    pub name: Option<String>,
    /// New description.
    #[validate(length(max = 2000))]
    pub description: Option<String>,
    /// New typical price.
    pub default_price: Option<Money>,
    /// New tax rate.
    pub tax_rate: Option<TaxRate>,
    /// New visit length in minutes.
    #[validate(range(min = 15, max = 720))]
    pub duration_minutes: Option<u32>,
    /// New warranty length in days.
    #[validate(range(min = 0, max = 3650))]
    pub warranty_days: Option<u32>,
    /// Activate or deactivate the service.
    pub active: Option<bool>,
}

impl CreateService {
    /// Validates the request.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::Validation`] listing every problem.
    pub fn check(&self, currency: Currency) -> Result<(), FieldServiceError> {
        run_validation(self, |errors| {
            check_text(errors, "name", &self.name, false);
            if self.default_price.currency() != currency {
                errors.push(
                    "default_price.currency",
                    "currency",
                    format!("must be {currency}"),
                );
            }
        })
    }
}

impl UpdateService {
    /// Validates the request.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::Validation`] listing every problem.
    pub fn check(&self, currency: Currency) -> Result<(), FieldServiceError> {
        run_validation(self, |errors| {
            if self.name.is_none()
                && self.description.is_none()
                && self.default_price.is_none()
                && self.tax_rate.is_none()
                && self.duration_minutes.is_none()
                && self.warranty_days.is_none()
                && self.active.is_none()
            {
                errors.push("", "empty", "at least one field must be provided");
            }
            if let Some(name) = &self.name {
                check_text(errors, "name", name, false);
            }
            if let Some(price) = self.default_price
                && price.currency() != currency
            {
                errors.push(
                    "default_price.currency",
                    "currency",
                    format!("must be {currency}"),
                );
            }
        })
    }
}

// -------------------------------------------------------------- technicians

/// A technician as seen by administrators and the technician.
#[derive(Debug, Clone, PartialEq, Serialize, Schema)]
pub struct Technician {
    /// Identifier.
    pub id: Uuid,
    /// The account subject this technician signs in with.
    pub user_id: String,
    /// Display name.
    pub name: String,
    /// Contact phone.
    pub phone: Option<String>,
    /// Home base used to rank dispatch suggestions. This is a fixed address,
    /// never a live position.
    pub base: Option<GeoPoint>,
    /// Services the technician can perform.
    pub skills: Vec<Uuid>,
    /// Whether the technician can be scheduled.
    pub active: bool,
    /// Average customer rating, 0 when unrated.
    pub rating_avg: f64,
    /// Number of ratings.
    pub rating_count: u32,
    /// Creation time (RFC 3339, UTC).
    pub created_at: String,
}

/// What customers see about a technician.
#[derive(Debug, Clone, PartialEq, Serialize, Schema)]
pub struct TechnicianBrief {
    /// Identifier.
    pub id: Uuid,
    /// Display name.
    pub name: String,
    /// Average customer rating, 0 when unrated.
    pub rating_avg: f64,
    /// Number of ratings.
    pub rating_count: u32,
}

/// Request body for creating a technician.
#[derive(Debug, Clone, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct CreateTechnician {
    /// The account subject the technician signs in with.
    #[validate(length(min = 1, max = 128))]
    pub user_id: String,
    /// Display name.
    #[validate(length(min = 1, max = 120))]
    pub name: String,
    /// Contact phone.
    pub phone: Option<String>,
    /// Home base for dispatch ranking.
    pub base: Option<GeoPoint>,
    /// Services the technician can perform.
    #[validate(length(max = 100))]
    pub skills: Vec<Uuid>,
}

/// Request body for changing a technician. Omitted fields stay unchanged.
#[derive(Debug, Clone, Default, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct UpdateTechnician {
    /// New display name.
    #[validate(length(min = 1, max = 120))]
    pub name: Option<String>,
    /// New phone.
    pub phone: Option<String>,
    /// New home base.
    pub base: Option<GeoPoint>,
    /// Replacement skill list.
    #[validate(length(max = 100))]
    pub skills: Option<Vec<Uuid>>,
    /// Activate or deactivate.
    pub active: Option<bool>,
}

impl CreateTechnician {
    /// Validates the request.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::Validation`] listing every problem.
    pub fn check(&self) -> Result<(), FieldServiceError> {
        run_validation(self, |errors| {
            check_text(errors, "user_id", &self.user_id, false);
            check_text(errors, "name", &self.name, false);
            if let Some(phone) = &self.phone {
                check_phone(errors, "phone", phone);
            }
        })
    }
}

impl UpdateTechnician {
    /// Validates the request.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::Validation`] listing every problem.
    pub fn check(&self) -> Result<(), FieldServiceError> {
        run_validation(self, |errors| {
            if self.name.is_none()
                && self.phone.is_none()
                && self.base.is_none()
                && self.skills.is_none()
                && self.active.is_none()
            {
                errors.push("", "empty", "at least one field must be provided");
            }
            if let Some(name) = &self.name {
                check_text(errors, "name", name, false);
            }
            if let Some(phone) = &self.phone {
                check_phone(errors, "phone", phone);
            }
        })
    }
}

// ---------------------------------------------------------------- work orders

/// Request body for asking for service.
#[derive(Debug, Clone, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct CreateRequest {
    /// The service wanted.
    pub service_id: Uuid,
    /// Short summary of the problem.
    #[validate(length(min = 1, max = 120))]
    pub title: String,
    /// Details.
    #[validate(length(max = 4000))]
    pub description: Option<String>,
    /// Urgency (default `normal`).
    pub priority: Option<Priority>,
    /// Where the work happens.
    #[validate(length(min = 1, max = 300))]
    pub address: String,
    /// Coordinates of the address, used for dispatch ranking.
    pub site: Option<GeoPoint>,
    /// Phone the technician can call.
    pub contact_phone: Option<String>,
}

impl CreateRequest {
    /// Validates the request.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::Validation`] listing every problem.
    pub fn check(&self) -> Result<(), FieldServiceError> {
        run_validation(self, |errors| {
            check_text(errors, "title", &self.title, false);
            check_text(errors, "address", &self.address, false);
            if let Some(description) = &self.description
                && !description.is_empty()
            {
                check_text(errors, "description", description, true);
            }
            if let Some(phone) = &self.contact_phone {
                check_phone(errors, "contact_phone", phone);
            }
        })
    }
}

/// The service a work order is for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Schema)]
pub struct ServiceBrief {
    /// Identifier.
    pub id: Uuid,
    /// Display name.
    pub name: String,
}

/// A line on a quote or invoice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Schema)]
pub struct DocLine {
    /// What the line charges for.
    pub kind: LineKind,
    /// Description.
    pub description: String,
    /// Quantity.
    pub quantity: u32,
    /// Unit price.
    pub unit_price: Money,
    /// Tax rate.
    pub tax_rate: TaxRate,
    /// Line amounts.
    pub amounts: Amounts,
}

/// A quote for a work order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Schema)]
pub struct Quote {
    /// Identifier.
    pub id: Uuid,
    /// 1 for the first quote, increasing with every revision.
    pub version: u32,
    /// State of the quote.
    pub status: QuoteStatus,
    /// Quoted lines.
    pub lines: Vec<DocLine>,
    /// Totals.
    pub totals: Amounts,
    /// The customer must accept before this time (RFC 3339, UTC).
    pub valid_until: String,
    /// Notes from the company.
    pub notes: String,
    /// Creation time (RFC 3339, UTC).
    pub created_at: String,
    /// When the customer decided.
    pub decided_at: Option<String>,
}

/// A short description of an invoice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Schema)]
pub struct InvoiceBrief {
    /// Identifier.
    pub id: Uuid,
    /// Human-readable number.
    pub number: String,
    /// State of the invoice.
    pub status: InvoiceStatus,
    /// Amount due.
    pub gross: Money,
}

/// A note on a work order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Schema)]
pub struct Note {
    /// Identifier.
    pub id: Uuid,
    /// Who wrote it: `customer`, `technician` or `admin`.
    pub author_role: String,
    /// The text.
    pub body: String,
    /// Whether the customer can read it.
    pub customer_visible: bool,
    /// Creation time (RFC 3339, UTC).
    pub created_at: String,
}

/// A customer's rating of a visit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Schema)]
pub struct ReviewView {
    /// Rating from 1 to 5.
    pub rating: u32,
    /// Optional comment.
    pub comment: Option<String>,
    /// Creation time (RFC 3339, UTC).
    pub created_at: String,
}

/// A work order. What it contains depends on who is asking: customers see
/// their own quote, invoice and customer-visible notes; technicians see the
/// job without prices; administrators see everything.
#[derive(Debug, Clone, PartialEq, Serialize, Schema)]
pub struct WorkOrder {
    /// Identifier.
    pub id: Uuid,
    /// Human-readable number such as `WO-00000042`.
    pub number: String,
    /// Lifecycle status.
    pub status: WorkOrderStatus,
    /// Where the technician is relative to the job. Always shown, whatever the
    /// technician's location sharing settings are.
    pub presence: Presence,
    /// The service requested.
    pub service: ServiceBrief,
    /// Short summary.
    pub title: String,
    /// Details.
    pub description: String,
    /// Urgency.
    pub priority: Priority,
    /// Where the work happens.
    pub address: String,
    /// Coordinates of the address.
    pub site: Option<GeoPoint>,
    /// Phone the technician can call.
    pub contact_phone: Option<String>,
    /// The customer account. Shown to administrators only.
    pub customer_id: Option<String>,
    /// The assigned technician.
    pub technician: Option<TechnicianBrief>,
    /// Start of the booked window.
    pub scheduled_start: Option<String>,
    /// End of the booked window.
    pub scheduled_end: Option<String>,
    /// When the technician set off.
    pub en_route_at: Option<String>,
    /// When work started.
    pub started_at: Option<String>,
    /// When work finished.
    pub completed_at: Option<String>,
    /// What the technician did. Set when the job is completed.
    pub completion_summary: Option<String>,
    /// When the order was cancelled.
    pub cancelled_at: Option<String>,
    /// Why it was cancelled.
    pub cancel_reason: Option<String>,
    /// The warranty lasts until this time.
    pub warranty_until: Option<String>,
    /// The order this one repairs under warranty.
    pub warranty_of: Option<Uuid>,
    /// The current quote. Hidden from technicians.
    pub quote: Option<Quote>,
    /// The invoice. Hidden from technicians.
    pub invoice: Option<InvoiceBrief>,
    /// Notes visible to the caller.
    pub notes: Vec<Note>,
    /// The customer's review.
    pub review: Option<ReviewView>,
    /// Creation time (RFC 3339, UTC).
    pub created_at: String,
}

/// A compact work order for list views.
#[derive(Debug, Clone, PartialEq, Serialize, Schema)]
pub struct WorkOrderSummary {
    /// Identifier.
    pub id: Uuid,
    /// Human-readable number.
    pub number: String,
    /// Lifecycle status.
    pub status: WorkOrderStatus,
    /// Where the technician is. Shown in every list, whatever the technician's
    /// location sharing settings are.
    pub presence: Presence,
    /// Service name.
    pub service_name: String,
    /// Short summary.
    pub title: String,
    /// Urgency.
    pub priority: Priority,
    /// Where the work happens.
    pub address: String,
    /// The assigned technician.
    pub technician: Option<TechnicianBrief>,
    /// Start of the booked window.
    pub scheduled_start: Option<String>,
    /// End of the booked window.
    pub scheduled_end: Option<String>,
    /// The customer account. Shown to administrators only.
    pub customer_id: Option<String>,
    /// Creation time (RFC 3339, UTC).
    pub created_at: String,
}

/// Query parameters for a customer's own orders.
#[derive(Debug, Clone, Default, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct MyOrdersQuery {
    /// Page size (1 to 100, default 20).
    pub limit: Option<u32>,
    /// Cursor from the previous page.
    pub cursor: Option<String>,
    /// Only orders in this status.
    pub status: Option<WorkOrderStatus>,
}

/// Query parameters for the administrator's order list.
#[derive(Debug, Clone, Default, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct AdminOrdersQuery {
    /// Page size (1 to 100, default 20).
    pub limit: Option<u32>,
    /// Cursor from the previous page.
    pub cursor: Option<String>,
    /// Only orders in this status.
    pub status: Option<WorkOrderStatus>,
    /// Only orders booked on this day (`YYYY-MM-DD`, in the shop's time zone).
    pub day: Option<String>,
    /// Only orders for this technician.
    pub technician_id: Option<Uuid>,
}

/// Query parameters for a technician's jobs.
#[derive(Debug, Clone, Default, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct TechJobsQuery {
    /// Page size (1 to 100, default 20).
    pub limit: Option<u32>,
    /// Cursor from the previous page.
    pub cursor: Option<String>,
    /// Only jobs in this status.
    pub status: Option<WorkOrderStatus>,
    /// Only jobs booked on this day (`YYYY-MM-DD`, in the shop's time zone).
    pub day: Option<String>,
}

/// Query parameters for listing catalog entries.
#[derive(Debug, Clone, Default, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct ListQuery {
    /// Page size (1 to 100, default 20).
    pub limit: Option<u32>,
    /// Cursor from the previous page.
    pub cursor: Option<String>,
}

macro_rules! page_query {
    ($($ty:ty),+) => {$(
        impl $ty {
            /// Converts to the shared pagination type.
            #[must_use]
            pub fn page(&self) -> sefir::PageQuery {
                sefir::PageQuery { limit: self.limit, cursor: self.cursor.clone() }
            }
        }
    )+};
}
page_query!(MyOrdersQuery, AdminOrdersQuery, TechJobsQuery, ListQuery);

/// Request body for cancelling.
#[derive(Debug, Clone, Default, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct CancelRequest {
    /// Why the order is cancelled.
    #[validate(length(max = 500))]
    pub reason: Option<String>,
}

impl CancelRequest {
    /// Validates the request.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::Validation`] listing every problem.
    pub fn check(&self) -> Result<(), FieldServiceError> {
        run_validation(self, |errors| {
            if let Some(reason) = &self.reason
                && !reason.is_empty()
            {
                check_text(errors, "reason", reason, true);
            }
        })
    }
}

/// Request body for adding a note.
#[derive(Debug, Clone, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct AddNote {
    /// The text.
    #[validate(length(min = 1, max = 2000))]
    pub body: String,
    /// Whether the customer can read it. Customers' own notes are always
    /// visible; technicians and administrators default to internal.
    pub customer_visible: Option<bool>,
}

impl AddNote {
    /// Validates the request.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::Validation`] listing every problem.
    pub fn check(&self) -> Result<(), FieldServiceError> {
        run_validation(self, |errors| check_text(errors, "body", &self.body, true))
    }
}

// ---------------------------------------------------------- quotes & invoices

/// One line of a quote or invoice request.
#[derive(Debug, Clone, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct LineInput {
    /// What the line charges for.
    pub kind: LineKind,
    /// Description.
    #[validate(length(min = 1, max = 200))]
    pub description: String,
    /// Quantity (1 to 1000).
    #[validate(range(min = 1, max = 1000))]
    pub quantity: u32,
    /// Unit price in the configured currency.
    pub unit_price: Money,
    /// Tax rate; the configured default applies when omitted.
    pub tax_rate: Option<TaxRate>,
}

fn check_lines(errors: &mut ValidationErrors, lines: &[LineInput], currency: Currency) {
    for (index, line) in lines.iter().enumerate() {
        check_text(
            errors,
            &format!("lines[{index}].description"),
            &line.description,
            false,
        );
        if line.unit_price.currency() != currency {
            errors.push(
                format!("lines[{index}].unit_price.currency"),
                "currency",
                format!("must be {currency}"),
            );
        }
    }
}

/// Request body for quoting.
#[derive(Debug, Clone, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct CreateQuote {
    /// The lines (1 to 50).
    #[validate(length(min = 1, max = 50))]
    pub lines: Vec<LineInput>,
    /// Notes for the customer.
    #[validate(length(max = 1000))]
    pub notes: Option<String>,
    /// How many days the quote stays valid (1 to 365).
    #[validate(range(min = 1, max = 365))]
    pub valid_days: Option<u32>,
}

impl CreateQuote {
    /// Validates the request.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::Validation`] listing every problem.
    pub fn check(&self, currency: Currency) -> Result<(), FieldServiceError> {
        run_validation(self, |errors| {
            check_lines(errors, &self.lines, currency);
            if let Some(notes) = &self.notes
                && !notes.is_empty()
            {
                check_text(errors, "notes", notes, true);
            }
        })
    }
}

/// Request body for invoicing.
#[derive(Debug, Clone, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct CreateInvoice {
    /// The lines (1 to 50).
    #[validate(length(min = 1, max = 50))]
    pub lines: Vec<LineInput>,
}

impl CreateInvoice {
    /// Validates the request.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::Validation`] listing every problem.
    pub fn check(&self, currency: Currency) -> Result<(), FieldServiceError> {
        run_validation(self, |errors| check_lines(errors, &self.lines, currency))
    }
}

/// An invoice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Schema)]
pub struct Invoice {
    /// Identifier.
    pub id: Uuid,
    /// Human-readable number such as `INV-00000007`.
    pub number: String,
    /// The work order it bills.
    pub work_order_id: Uuid,
    /// State of the invoice.
    pub status: InvoiceStatus,
    /// Billed lines.
    pub lines: Vec<DocLine>,
    /// Totals.
    pub totals: Amounts,
    /// A payment arrived that cannot be applied; the company must refund it.
    pub needs_refund: bool,
    /// Latest payment attempt.
    pub payment: Option<PaymentSummary>,
    /// Creation time (RFC 3339, UTC).
    pub created_at: String,
    /// When it was paid.
    pub paid_at: Option<String>,
    /// When it was voided.
    pub voided_at: Option<String>,
}

// ------------------------------------------------------------------ scheduling

/// Request body for booking a technician.
#[derive(Debug, Clone, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct ScheduleRequest {
    /// The technician to book.
    pub technician_id: Uuid,
    /// Start of the window (RFC 3339).
    #[validate(length(min = 20, max = 40))]
    pub start: String,
    /// End of the window (RFC 3339), at most 12 hours after the start.
    #[validate(length(min = 20, max = 40))]
    pub end: String,
}

/// Query parameters for dispatch suggestions.
#[derive(Debug, Clone, Default, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct SuggestQuery {
    /// Start of the window to check (RFC 3339).
    #[validate(length(min = 20, max = 40))]
    pub start: Option<String>,
    /// End of the window to check (RFC 3339).
    #[validate(length(min = 20, max = 40))]
    pub end: Option<String>,
}

/// A technician ranked for a job.
#[derive(Debug, Clone, PartialEq, Serialize, Schema)]
pub struct Suggestion {
    /// The technician.
    pub technician: TechnicianBrief,
    /// Straight-line distance from the technician's home base to the site.
    pub distance_m: Option<u32>,
    /// Estimated travel time from the home base.
    pub travel_minutes: Option<u32>,
    /// Jobs already booked on the day of the window (or today).
    pub jobs_that_day: u32,
    /// Whether the technician is free for the whole window, when one was given.
    pub free_in_window: Option<bool>,
}

/// Request body for finishing a job.
#[derive(Debug, Clone, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct CompleteRequest {
    /// What was done. Shown to the customer.
    #[validate(length(min = 1, max = 2000))]
    pub summary: String,
}

impl CompleteRequest {
    /// Validates the request.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::Validation`] listing every problem.
    pub fn check(&self) -> Result<(), FieldServiceError> {
        run_validation(self, |errors| {
            check_text(errors, "summary", &self.summary, true)
        })
    }
}

impl ScheduleRequest {
    /// Validates the request shape; the window itself is checked against the
    /// clock and the technician's calendar by the service.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::Validation`] listing every problem.
    pub fn check(&self) -> Result<(), FieldServiceError> {
        run_validation(self, |_| {})
    }
}

// --------------------------------------------------------------- location

/// A technician's location sharing preference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Schema)]
pub struct PrivacyView {
    /// `per_order` shares only for orders the technician allows; `blocked`
    /// never shares.
    pub mode: SharingMode,
    /// Orders the technician currently shares their position for.
    pub shared_work_orders: Vec<Uuid>,
}

/// Request body for changing the preference.
#[derive(Debug, Clone, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct SetPrivacy {
    /// The new mode. `blocked` also withdraws every existing permission.
    pub mode: SharingMode,
}

/// Request body for allowing or withdrawing sharing for one order.
#[derive(Debug, Clone, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct SetSharing {
    /// `true` to show the position to the order's customer while travelling,
    /// `false` to withdraw.
    pub share: bool,
}

/// A position report from a technician's device.
#[derive(Debug, Clone, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct PositionUpdate {
    /// Latitude in degrees.
    #[validate(range(min = -90.0, max = 90.0))]
    pub lat: f64,
    /// Longitude in degrees.
    #[validate(range(min = -180.0, max = 180.0))]
    pub lng: f64,
    /// Reported accuracy in metres.
    #[validate(range(min = 0, max = 100000))]
    pub accuracy_m: Option<u32>,
}

impl PositionUpdate {
    /// Validates the report and returns the coordinate.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::Validation`] for out-of-range values.
    pub fn check(&self) -> Result<GeoPoint, FieldServiceError> {
        let mut result = None;
        run_validation(self, |errors| match GeoPoint::new(self.lat, self.lng) {
            Ok(point) => result = Some(point),
            Err(error) => errors.push("lat", "range", error.to_string()),
        })?;
        result.ok_or(FieldServiceError::Corrupt("position check"))
    }
}

/// What a position report did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Schema)]
pub struct PositionResult {
    /// `false` when nothing was kept because no order is currently sharing.
    pub stored: bool,
}

/// What a customer can see about their technician's position.
#[derive(Debug, Clone, PartialEq, Serialize, Schema)]
pub struct LocationView {
    /// Whether a position is available. `false` means "not shared right now",
    /// whatever the reason.
    pub shared: bool,
    /// The technician's position.
    pub point: Option<GeoPoint>,
    /// Reported accuracy in metres.
    pub accuracy_m: Option<u32>,
    /// When the position was reported (RFC 3339, UTC).
    pub updated_at: Option<String>,
    /// Straight-line distance to the site.
    pub distance_m: Option<u32>,
    /// Estimated travel time to the site.
    pub eta_minutes: Option<u32>,
}

// ----------------------------------------------------------- reviews & claims

/// Request body for rating a visit.
#[derive(Debug, Clone, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct CreateReview {
    /// Rating from 1 to 5.
    #[validate(range(min = 1, max = 5))]
    pub rating: u32,
    /// Optional comment.
    #[validate(length(max = 1000))]
    pub comment: Option<String>,
}

impl CreateReview {
    /// Validates the request.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::Validation`] listing every problem.
    pub fn check(&self) -> Result<(), FieldServiceError> {
        run_validation(self, |errors| {
            if let Some(comment) = &self.comment
                && !comment.is_empty()
            {
                check_text(errors, "comment", comment, true);
            }
        })
    }
}

/// Request body for a warranty claim.
#[derive(Debug, Clone, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct CreateClaim {
    /// What is wrong.
    #[validate(length(min = 1, max = 2000))]
    pub description: String,
}

impl CreateClaim {
    /// Validates the request.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::Validation`] listing every problem.
    pub fn check(&self) -> Result<(), FieldServiceError> {
        run_validation(self, |errors| {
            check_text(errors, "description", &self.description, true)
        })
    }
}

/// Request body for deciding a claim.
#[derive(Debug, Clone, Default, Deserialize, Schema, Validate)]
#[serde(deny_unknown_fields)]
pub struct DecideClaim {
    /// A note for the customer.
    #[validate(length(max = 1000))]
    pub note: Option<String>,
}

impl DecideClaim {
    /// Validates the request.
    ///
    /// # Errors
    ///
    /// Returns [`FieldServiceError::Validation`] listing every problem.
    pub fn check(&self) -> Result<(), FieldServiceError> {
        run_validation(self, |errors| {
            if let Some(note) = &self.note
                && !note.is_empty()
            {
                check_text(errors, "note", note, true);
            }
        })
    }
}

/// A warranty claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Schema)]
pub struct Claim {
    /// Identifier.
    pub id: Uuid,
    /// The completed work order the claim is about.
    pub work_order_id: Uuid,
    /// State of the claim.
    pub status: ClaimStatus,
    /// What is wrong.
    pub description: String,
    /// The company's note.
    pub decision_note: Option<String>,
    /// The follow-up visit created when the claim was accepted.
    pub followup_work_order_id: Option<Uuid>,
    /// Creation time (RFC 3339, UTC).
    pub created_at: String,
    /// When the claim was decided.
    pub decided_at: Option<String>,
}

/// Body returned to the payment provider.
#[derive(Debug, Clone, Serialize, Schema)]
pub struct WebhookAck {
    /// Processing result.
    pub status: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(error: FieldServiceError) -> Vec<String> {
        match error {
            FieldServiceError::Validation(errors) => {
                errors.errors.into_iter().map(|e| e.field).collect()
            }
            other => panic!("expected validation error, got {other}"),
        }
    }

    fn request() -> CreateRequest {
        CreateRequest {
            service_id: Uuid::nil(),
            title: "Boiler leaks".to_owned(),
            description: Some("Water on the floor.\nStarted today.".to_owned()),
            priority: None,
            address: "1 Main St".to_owned(),
            site: None,
            contact_phone: Some("+90 555 123 45 67".to_owned()),
        }
    }

    #[test]
    fn valid_requests_pass_and_multiline_text_is_allowed() {
        assert!(request().check().is_ok());
    }

    #[test]
    fn requests_reject_blank_control_and_bad_phone_input() {
        let mut bad = request();
        bad.title = "   ".to_owned();
        assert!(bad.check().is_err());
        let mut bad = request();
        bad.address = "x\u{0}y".to_owned();
        assert!(bad.check().is_err());
        let mut bad = request();
        bad.title = "line\nbreak".to_owned();
        assert!(
            bad.check().is_err(),
            "single-line fields reject line breaks"
        );
        for phone in ["abc", "123", "+", "(((((", "1234;DROP", &"1".repeat(40)] {
            let mut bad = request();
            bad.contact_phone = Some(phone.to_owned());
            assert!(bad.check().is_err(), "{phone:?}");
        }
    }

    #[test]
    fn quote_lines_are_checked_per_line() {
        let line = |description: &str, currency: Currency| LineInput {
            kind: LineKind::Labor,
            description: description.to_owned(),
            quantity: 1,
            unit_price: Money::new(1_000, currency),
            tax_rate: None,
        };
        let quote = CreateQuote {
            lines: vec![
                line("ok", Currency::Try),
                line("  ", Currency::Try),
                line("ok", Currency::Usd),
            ],
            notes: None,
            valid_days: None,
        };
        let got = fields(quote.check(Currency::Try).unwrap_err());
        assert!(got.contains(&"lines[1].description".to_owned()), "{got:?}");
        assert!(
            got.contains(&"lines[2].unit_price.currency".to_owned()),
            "{got:?}"
        );
        let empty = CreateQuote {
            lines: vec![],
            notes: None,
            valid_days: None,
        };
        assert!(empty.check(Currency::Try).is_err());
    }

    #[test]
    fn positions_are_range_checked() {
        let ok = PositionUpdate {
            lat: 41.0,
            lng: 29.0,
            accuracy_m: Some(10),
        };
        assert_eq!(ok.check().unwrap().lat(), 41.0);
        for (lat, lng) in [(91.0, 0.0), (0.0, 181.0), (f64::NAN, 0.0)] {
            let bad = PositionUpdate {
                lat,
                lng,
                accuracy_m: None,
            };
            assert!(bad.check().is_err(), "{lat},{lng}");
        }
    }

    #[test]
    fn updates_need_at_least_one_field() {
        assert!(UpdateService::default().check(Currency::Try).is_err());
        assert!(UpdateTechnician::default().check().is_err());
        let ok = UpdateTechnician {
            active: Some(false),
            ..UpdateTechnician::default()
        };
        assert!(ok.check().is_ok());
    }

    #[test]
    fn unknown_fields_are_rejected() {
        assert!(serde_json::from_str::<SetSharing>(r#"{"share":true,"x":1}"#).is_err());
        assert!(serde_json::from_str::<SetPrivacy>(r#"{"mode":"everyone"}"#).is_err());
        assert!(serde_json::from_str::<SetPrivacy>(r#"{"mode":"blocked"}"#).is_ok());
    }

    #[test]
    fn reviews_are_bounded() {
        assert!(
            CreateReview {
                rating: 0,
                comment: None
            }
            .check()
            .is_err()
        );
        assert!(
            CreateReview {
                rating: 6,
                comment: None
            }
            .check()
            .is_err()
        );
        assert!(
            CreateReview {
                rating: 5,
                comment: Some("great".into())
            }
            .check()
            .is_ok()
        );
    }
}
