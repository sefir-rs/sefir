//! Core primitives for the Sefir web API framework.
//!
//! Most applications should depend on the facade crate [`sefir`] instead of
//! using this crate directly; the facade re-exports everything here and adds
//! the application builder, server entry point, and test client.
//!
//! [`sefir`]: https://docs.rs/sefir

#![doc(html_root_url = "https://docs.rs/sefir-core/0.1.0")]

pub mod config;
pub mod error;
pub mod extract;
pub mod multipart;
pub mod response;
pub mod route;
pub mod schema;
pub mod secret;
pub mod state;
pub mod validate;

pub use config::ConfigError;
pub use error::{ApiError, ApiResult, PROBLEM_TYPE_BASE, ProblemDetails, problem_type_uri};
pub use extract::{Json, Path, Query, State, Validated};
pub use multipart::{Multipart, MultipartField, MultipartLimits};
pub use response::NoContent;
pub use route::{
    Method, ParamDoc, ParamLocation, RequestBodyDoc, ResponseDoc, RouteEntry, RouteSpec,
};
pub use schema::Schema;
pub use secret::Secret;
pub use state::SefirState;
pub use validate::{
    EmailCheck, FieldError, LengthCheck, RangeCheck, Validate, ValidationErrors, is_valid_email,
};

#[doc(hidden)]
pub use serde_json::Value;
