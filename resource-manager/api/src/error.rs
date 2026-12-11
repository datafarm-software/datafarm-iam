use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use resources::error::Error;
use serde::Serialize;
use utoipa::ToSchema;

/// Every failure the admin API can return. Bodies are deliberately terse: the same
/// `{"error": "..."}` shape for all of them, with no internals.
#[derive(Debug)]
pub enum ApiError {
    /// Missing, malformed, expired or wrongly-signed token.
    Unauthorized,
    /// Valid token, but not from a first-party client or without admin authority.
    Forbidden(&'static str),
    NotFound,
    Conflict(&'static str),
    BadRequest(&'static str),
    Internal,
}

#[derive(Serialize, ToSchema)]
pub struct ErrorBody {
    pub error: String,
}

impl From<Error> for ApiError {
    fn from(e: Error) -> Self {
        match e {
            Error::NotFound => ApiError::NotFound,
            Error::Conflict(m) => ApiError::Conflict(m),
            Error::NodeLimit => ApiError::BadRequest("node depth limit reached"),
            other => {
                eprintln!("internal error: {other:?}");
                ApiError::Internal
            }
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, msg) = match self {
            ApiError::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
            ApiError::Forbidden(m) => (StatusCode::FORBIDDEN, m),
            ApiError::NotFound => (StatusCode::NOT_FOUND, "not found"),
            ApiError::Conflict(m) => (StatusCode::CONFLICT, m),
            ApiError::BadRequest(m) => (StatusCode::UNPROCESSABLE_ENTITY, m),
            ApiError::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
        };
        let mut res = (status, Json(ErrorBody { error: msg.into() })).into_response();
        if status == StatusCode::UNAUTHORIZED {
            res.headers_mut()
                .insert("www-authenticate", "Bearer".parse().unwrap());
        }
        res
    }
}
