//! Field service building blocks for Sefir: work orders, quotes, scheduling,
//! technicians, privacy-aware location, invoices and payments, reviews, and
//! warranty claims.
//!
//! Start with [`FieldService`] and [`install`]. See the guide chapter and
//! `examples/fieldservice` for a complete application.

pub mod api;
mod billing;
pub mod clock;
pub mod config;
pub mod db;
mod enums;
pub mod error;
mod feedback;
pub mod geo;
mod location;
pub mod models;
mod orders;
mod quotes;
mod rows;
mod schedule;
pub mod schema;
pub mod service;
pub mod status;

pub use api::install;
pub use config::FieldServiceConfig;
pub use error::FieldServiceError;
pub use service::{FieldService, Viewer};
