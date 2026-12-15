//! Typed extractors that turn rejections into RFC 9457 Problem Details.

use std::ops::Deref;

use axum::body::Body;
use axum::extract::rejection::{JsonRejection, PathRejection, QueryRejection};
use axum::extract::{FromRequest, FromRequestParts, Path as AxumPath, Query as AxumQuery, Request};
use axum::response::{IntoResponse, Response};
use http::request::Parts;
use http::{HeaderValue, StatusCode, header};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::ApiError;
use crate::state::SefirState;
use crate::validate::{Validate, ValidationErrors};

fn map_json_rejection(rejection: &JsonRejection) -> ApiError {
    let status = rejection.status();
    let code = match status {
        StatusCode::UNSUPPORTED_MEDIA_TYPE => "unsupported_media_type",
        StatusCode::PAYLOAD_TOO_LARGE => "payload_too_large",
        StatusCode::UNPROCESSABLE_ENTITY => "invalid_body",
        _ => "invalid_json",
    };
    ApiError::new(status, code, rejection.body_text())
}

fn map_query_rejection(rejection: &QueryRejection) -> ApiError {
    ApiError::new(rejection.status(), "invalid_query", rejection.body_text())
}

fn map_path_rejection(rejection: &PathRejection) -> ApiError {
    ApiError::new(rejection.status(), "invalid_path", rejection.body_text())
}

fn validate_or_error<T: Validate>(value: T) -> Result<T, ApiError> {
    let mut errors = ValidationErrors::new();
    value.validate("", &mut errors);
    if errors.is_empty() {
        Ok(value)
    } else {
        Err(ApiError::validation(errors))
    }
}

/// A JSON request body extractor and JSON response.
///
/// This is Sefir's replacement for `axum::Json`. Extractor failures use
/// Problem Details with codes `invalid_json` (`400`), `invalid_body` (`422`),
/// `unsupported_media_type` (`415`) or `payload_too_large` (`413`).
pub struct Json<T>(
    /// The JSON value.
    pub T,
);

impl<T> Deref for Json<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T, S> FromRequest<S> for Json<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match axum::Json::<T>::from_request(req, state).await {
            Ok(axum::Json(value)) => Ok(Self(value)),
            Err(rejection) => Err(map_json_rejection(&rejection)),
        }
    }
}

impl<T: Serialize> IntoResponse for Json<T> {
    fn into_response(self) -> Response {
        match serde_json::to_vec(&self.0) {
            Ok(body) => {
                let mut response = Response::new(Body::from(body));
                response.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                response
            }
            Err(error) => ApiError::internal_from(error).into_response(),
        }
    }
}

/// A validated JSON request body.
///
/// Use `Validated<Json<T>>` in a handler to run [`Validate`] before the handler
/// body executes. Validation failures return `422` with code
/// `validation_error` and a list of field-level failures.
pub struct Validated<T>(
    /// The inner extractor after successful validation.
    pub T,
);

impl<T> Deref for Validated<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> FromRequest<SefirState> for Validated<Json<T>>
where
    T: DeserializeOwned + Validate,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &SefirState) -> Result<Self, Self::Rejection> {
        let Json(value) = Json::<T>::from_request(req, state).await?;
        validate_or_error(value).map(|value| Self(Json(value)))
    }
}

impl<T> FromRequestParts<SefirState> for Validated<Query<T>>
where
    T: DeserializeOwned + Validate,
{
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &SefirState,
    ) -> Result<Self, Self::Rejection> {
        let Query(value) = Query::<T>::from_request_parts(parts, state).await?;
        validate_or_error(value).map(|value| Self(Query(value)))
    }
}

/// A query string extractor with Problem Details rejections.
pub struct Query<T>(
    /// The deserialized query value.
    pub T,
);

impl<T> Deref for Query<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T, S> FromRequestParts<S> for Query<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match AxumQuery::<T>::from_request_parts(parts, state).await {
            Ok(AxumQuery(value)) => Ok(Self(value)),
            Err(rejection) => Err(map_query_rejection(&rejection)),
        }
    }
}

/// A path parameter extractor with Problem Details rejections.
pub struct Path<T>(
    /// The deserialized path value.
    pub T,
);

impl<T> Deref for Path<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T, S> FromRequestParts<S> for Path<T>
where
    T: DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match AxumPath::<T>::from_request_parts(parts, state).await {
            Ok(AxumPath(value)) => Ok(Self(value)),
            Err(rejection) => Err(map_path_rejection(&rejection)),
        }
    }
}

/// Extracts a clone of a value registered with `App::state`.
///
/// Missing state is a server configuration error: the client receives a
/// generic `500` and the type name is written to the server log.
pub struct State<T>(
    /// The cloned application state value.
    pub T,
);

impl<T> Deref for State<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> FromRequestParts<SefirState> for State<T>
where
    T: Clone + Send + Sync + 'static,
{
    type Rejection = ApiError;

    async fn from_request_parts(
        _parts: &mut Parts,
        state: &SefirState,
    ) -> Result<Self, Self::Rejection> {
        state.get::<T>().map(Self).ok_or_else(|| {
            ApiError::internal_from(format!(
                "application state `{}` was not registered; add it with `App::state(...)`",
                SefirState::missing_type_name::<T>()
            ))
        })
    }
}
