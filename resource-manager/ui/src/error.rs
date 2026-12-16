use axum::{
    http::{HeaderValue, StatusCode},
    response::{IntoResponse, Redirect, Response},
};

use crate::{api::ApiError, oidc::OidcError};

/// Header set on "go and log in" responses. `web::finish_middleware` removes it
/// and, for GET requests, adds the page the user wanted as `return_to`.
pub const LOGIN_MARKER: &str = "x-df-login-required";

/// Attached to error responses; `web::finish_middleware` renders it inside the
/// normal layout, so the user still sees the header and the logout button.
#[derive(Debug, Clone)]
pub struct ErrorInfo {
    pub title: &'static str,
    pub message: String,
}

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("login required")]
    LoginRequired,
    #[error("api: {0}")]
    Api(#[from] ApiError),
    #[error("oidc: {0}")]
    Oidc(#[from] OidcError),
    #[error("{0}")]
    BadRequest(String),
    #[error("invalid form token")]
    Csrf,
    #[error("render: {0}")]
    Render(#[from] askama::Error),
}

pub fn login_redirect(return_to: Option<&str>) -> Redirect {
    match return_to {
        Some(p) => {
            let q = url::form_urlencoded::Serializer::new(String::new()).append_pair("return_to", p).finish();
            Redirect::to(&format!("/login?{q}"))
        }
        None => Redirect::to("/login"),
    }
}

fn error(status: StatusCode, title: &'static str, message: &str) -> Response {
    let mut r = status.into_response();
    r.extensions_mut().insert(ErrorInfo { title, message: message.to_string() });
    r
}

fn login_required() -> Response {
    let mut r = login_redirect(None).into_response();
    r.headers_mut().insert(LOGIN_MARKER, HeaderValue::from_static("1"));
    r
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        match self {
            AppError::LoginRequired | AppError::Api(ApiError::Unauthorized) => login_required(),
            AppError::Api(ApiError::Forbidden | ApiError::NotFound) => error(
                StatusCode::NOT_FOUND,
                "Not available",
                "This page doesn't exist, or you don't have access to it.",
            ),
            AppError::Api(e) => {
                eprintln!("api error: {e}");
                error(
                    StatusCode::BAD_GATEWAY,
                    "Something went wrong",
                    "The admin API couldn't be reached or failed. Try again shortly.",
                )
            }
            AppError::Oidc(e @ (OidcError::InvalidIdToken(_) | OidcError::Rejected(_))) => {
                eprintln!("login rejected: {e}");
                error(
                    StatusCode::UNAUTHORIZED,
                    "Login failed",
                    "Keycloak didn't accept this login. Start again from the login page.",
                )
            }
            AppError::Oidc(e) => {
                eprintln!("oidc error: {e}");
                error(StatusCode::BAD_GATEWAY, "Login unavailable", "Keycloak couldn't be reached. Try again shortly.")
            }
            AppError::BadRequest(m) => error(StatusCode::BAD_REQUEST, "Bad request", &m),
            AppError::Csrf => error(
                StatusCode::FORBIDDEN,
                "Form expired",
                "The form token was missing or didn't match. Go back, reload the page and try again.",
            ),
            AppError::Render(e) => {
                eprintln!("template error: {e}");
                error(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong", "The page couldn't be displayed.")
            }
        }
    }
}
