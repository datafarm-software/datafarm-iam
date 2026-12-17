//! Middleware and extractors shared by all pages.

use axum::{
    body::{Body, to_bytes},
    extract::{FromRequestParts, Request},
    http::{Method, StatusCode, header, request::Parts},
    middleware::Next,
    response::{Html, IntoResponse, Response},
};
use askama::Template;

use crate::{
    AppState,
    error::{AppError, ErrorInfo, LOGIN_MARKER, login_redirect},
    oidc::now,
    pages::{Ctx, ErrorPage, UserView},
    session::SessionHandle,
    util::ct_eq,
};

const MAX_FORM_BYTES: usize = 64 * 1024;
/// Refresh the access token when it has less than this long to live.
const REFRESH_SKEW: i64 = 30;

pub fn session_handle(parts: &Parts) -> Result<SessionHandle, AppError> {
    parts
        .extensions
        .get::<SessionHandle>()
        .cloned()
        .ok_or_else(|| AppError::BadRequest("no session".into()))
}

/// Build the layout context for the current session, consuming its flash messages.
pub async fn ctx(handle: &SessionHandle) -> Ctx {
    let mut s = handle.lock().await;
    let user = s.auth.as_ref().map(|a| UserView { name: a.identity.name.clone(), email: a.identity.email.clone() });
    Ctx { user, csrf: s.csrf.clone(), flash: std::mem::take(&mut s.flash).into_iter().map(Into::into).collect(), pending: None }
}

pub fn render<T: Template>(t: T) -> Result<Html<String>, AppError> {
    Ok(Html(t.render()?))
}

/// The logged-in user. Extracting it refreshes the access token when needed, and
/// sends the browser to the login page if there's no usable login.
pub struct User {
    pub sub: String,
    pub access_token: String,
    pub handle: SessionHandle,
}

impl FromRequestParts<AppState> for User {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, AppError> {
        let handle = session_handle(parts)?;
        // Held across the refresh so concurrent requests don't both spend the
        // same (rotating) refresh token.
        let mut s = handle.lock().await;
        let auth = s.auth.clone().ok_or(AppError::LoginRequired)?;
        if auth.tokens.expires_at - now() >= REFRESH_SKEW {
            return Ok(User { sub: auth.identity.sub, access_token: auth.tokens.access_token, handle: handle.clone() });
        }
        let refreshed = match auth.tokens.refresh_token.as_deref() {
            Some(rt) => state.oidc.refresh(rt, auth.tokens.id_token.clone()).await.ok(),
            None => None,
        };
        match refreshed {
            Some(tokens) => {
                let access_token = tokens.access_token.clone();
                s.auth.as_mut().expect("checked above").tokens = tokens;
                Ok(User { sub: auth.identity.sub, access_token, handle: handle.clone() })
            }
            None => {
                s.auth = None;
                Err(AppError::LoginRequired)
            }
        }
    }
}

/// Turns the marker responses from `AppError` into their final form:
/// login redirects remember the wanted page; errors get the full layout.
pub async fn finish_middleware(req: Request, next: Next) -> Response {
    let handle = req.extensions().get::<SessionHandle>().cloned();
    let method = req.method().clone();
    let wanted = req.uri().path_and_query().map(|p| p.as_str().to_string());
    let mut resp = next.run(req).await;

    if resp.headers_mut().remove(LOGIN_MARKER).is_some() {
        let return_to = if method == Method::GET { wanted.as_deref() } else { None };
        return login_redirect(return_to).into_response();
    }
    if let Some(info) = resp.extensions_mut().remove::<ErrorInfo>() {
        let ctx = match &handle {
            Some(h) => ctx(h).await,
            None => Ctx { user: None, csrf: String::new(), flash: vec![], pending: None },
        };
        let status = resp.status();
        let body = ErrorPage { ctx, title: info.title, message: info.message }
            .render()
            .unwrap_or_else(|_| info.title.to_string());
        return (status, Html(body)).into_response();
    }
    resp
}

/// Rejects state-changing requests that don't carry the session's CSRF token,
/// either in an `x-csrf-token` header or a `csrf` form field.
pub async fn csrf_middleware(req: Request, next: Next) -> Response {
    if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        return next.run(req).await;
    }
    let Some(handle) = req.extensions().get::<SessionHandle>().cloned() else {
        return AppError::Csrf.into_response();
    };
    let expected = handle.lock().await.csrf.clone();

    if let Some(h) = req.headers().get("x-csrf-token") {
        return if h.to_str().is_ok_and(|v| ct_eq(v, &expected)) {
            next.run(req).await
        } else {
            AppError::Csrf.into_response()
        };
    }

    let is_form = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/x-www-form-urlencoded"));
    if !is_form {
        return AppError::Csrf.into_response();
    }
    let (parts, body) = req.into_parts();
    let bytes = match to_bytes(body, MAX_FORM_BYTES).await {
        Ok(b) => b,
        Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    };
    let ok = url::form_urlencoded::parse(&bytes).any(|(k, v)| k == "csrf" && ct_eq(&v, &expected));
    if !ok {
        return AppError::Csrf.into_response();
    }
    next.run(Request::from_parts(parts, Body::from(bytes))).await
}
