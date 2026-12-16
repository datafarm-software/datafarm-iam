use axum::{
    extract::{Query, State},
    http::{HeaderValue, header},
    response::{Html, IntoResponse, Redirect, Response},
};
use serde::Deserialize;

use crate::{
    AppState,
    error::AppError,
    pages::{HomePage, NoAccessPage},
    session::{Authed, PendingLogin, SessionHandle},
    util::{ct_eq, random_token, safe_return_to},
    web::{User, ctx, render},
};

pub async fn home(State(st): State<AppState>, user: User) -> Result<Html<String>, AppError> {
    let grants = st.api.user_grants(&user.access_token, &user.sub).await?;
    let admin_nodes = grants.iter().filter(|g| g.role == "admin").count();
    let ctx = ctx(&user.handle).await;
    if admin_nodes == 0 {
        return render(NoAccessPage { ctx });
    }
    render(HomePage { ctx, admin_nodes })
}

#[derive(Deserialize)]
pub struct LoginQuery {
    return_to: Option<String>,
}

/// Starts a login: remembers state, nonce and the PKCE verifier in the session,
/// then sends the browser to Keycloak.
pub async fn login(
    State(st): State<AppState>,
    axum::Extension(handle): axum::Extension<SessionHandle>,
    Query(q): Query<LoginQuery>,
) -> Result<Redirect, AppError> {
    let pending = PendingLogin {
        state: random_token(24),
        nonce: random_token(24),
        verifier: random_token(48),
        return_to: q.return_to.as_deref().and_then(safe_return_to),
    };
    let url = st.oidc.authorization_url(&pending.state, &pending.nonce, &pending.verifier).await?;
    handle.lock().await.pending_login = Some(pending);
    Ok(Redirect::to(&url))
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

pub async fn callback(
    State(st): State<AppState>,
    axum::Extension(handle): axum::Extension<SessionHandle>,
    Query(q): Query<CallbackQuery>,
) -> Result<Redirect, AppError> {
    // A login attempt is single use, whatever happens next.
    let pending = handle.lock().await.pending_login.take();
    if let Some(e) = q.error {
        eprintln!("keycloak returned an error to the callback: {e}");
        return Err(AppError::BadRequest("The login was cancelled or refused. Start again from the login page.".into()));
    }
    let pending = pending.ok_or_else(|| AppError::BadRequest("This login link has expired. Start again from the login page.".into()))?;
    let state_ok = q.state.as_deref().is_some_and(|s| ct_eq(s, &pending.state));
    let code = q.code.filter(|_| state_ok).ok_or_else(|| AppError::BadRequest("The login response didn't match this browser session. Start again.".into()))?;

    let (tokens, identity) = st.oidc.exchange_code(&code, &pending.verifier, &pending.nonce).await?;

    let mut s = handle.lock().await;
    s.rotate();
    s.auth = Some(Authed { identity, tokens });
    Ok(Redirect::to(pending.return_to.as_deref().unwrap_or("/")))
}

/// Ends the UI session and the Keycloak session.
pub async fn logout(
    State(st): State<AppState>,
    axum::Extension(handle): axum::Extension<SessionHandle>,
) -> Result<Redirect, AppError> {
    let id_token = {
        let mut s = handle.lock().await;
        let t = s.auth.take().and_then(|a| a.tokens.id_token);
        s.staged_moves.clear();
        s.rotate();
        t
    };
    match st.oidc.logout_url(id_token.as_deref()).await {
        Ok(Some(url)) => Ok(Redirect::to(&url)),
        // No end-session endpoint, or Keycloak unreachable: the UI side is already logged out.
        _ => Ok(Redirect::to("/")),
    }
}

const APP_CSS: &str = concat!(include_str!("../styles/brand.css"), "\n", include_str!("../styles/app.css"));
const LOGO: &str = include_str!("../static/logo-icon.svg");
const FAVICON: &[u8] = include_bytes!("../static/favicon.ico");

fn cached(content_type: &'static str, body: impl IntoResponse) -> Response {
    let mut r = body.into_response();
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=3600"));
    r
}

pub async fn css() -> Response {
    cached("text/css; charset=utf-8", APP_CSS)
}

pub async fn logo() -> Response {
    cached("image/svg+xml", LOGO)
}

pub async fn favicon() -> Response {
    cached("image/x-icon", FAVICON)
}
