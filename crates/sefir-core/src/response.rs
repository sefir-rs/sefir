//! Response helpers shared by handlers.

use axum::response::{IntoResponse, Response};
use http::StatusCode;

/// A handler response with an empty body and `204 No Content` status.
///
/// Use it with `#[delete("/items/{id}", status = 204)]` so the OpenAPI
/// operation documents the same status the handler actually returns.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoContent;

impl IntoResponse for NoContent {
    fn into_response(self) -> Response {
        StatusCode::NO_CONTENT.into_response()
    }
}
