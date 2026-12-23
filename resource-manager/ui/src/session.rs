//! Server-side sessions. The browser only holds an opaque id.

use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

use async_trait::async_trait;
use axum::{
    extract::{Request, State},
    middleware::Next,
    response::Response,
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};

use crate::{
    oidc::{Identity, TokenSet, now},
    util::random_token,
};

pub const COOKIE: &str = "df_admin_session";
/// Absolute lifetime of a session, in seconds.
const MAX_AGE: i64 = 12 * 3600;

#[derive(Debug, Clone)]
pub struct PendingLogin {
    pub state: String,
    pub nonce: String,
    pub verifier: String,
    pub return_to: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Authed {
    pub identity: Identity,
    pub tokens: TokenSet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashKind {
    Success,
    Error,
}

#[derive(Debug, Clone)]
pub struct Flash {
    pub kind: FlashKind,
    pub text: String,
    /// Optional `(href, label)` shown after the text.
    pub link: Option<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub id: String,
    pub csrf: String,
    pub created_at: i64,
    pub pending_login: Option<PendingLogin>,
    pub auth: Option<Authed>,
    pub flash: Vec<Flash>,
}

impl Session {
    pub fn new() -> Self {
        Self {
            id: random_token(32),
            csrf: random_token(32),
            created_at: now(),
            pending_login: None,
            auth: None,
            flash: vec![],
        }
    }

    /// New id and CSRF token, to be called whenever privilege changes (login).
    pub fn rotate(&mut self) {
        self.id = random_token(32);
        self.csrf = random_token(32);
    }

    pub fn push_flash(&mut self, kind: FlashKind, text: impl Into<String>) {
        self.flash.push(Flash { kind, text: text.into(), link: None });
    }

    pub fn push_flash_with_link(&mut self, kind: FlashKind, text: impl Into<String>, href: String, label: String) {
        self.flash.push(Flash { kind, text: text.into(), link: Some((href, label)) });
    }

    /// Anonymous sessions with nothing in them aren't worth storing.
    fn is_empty(&self) -> bool {
        self.pending_login.is_none() && self.auth.is_none() && self.flash.is_empty()
    }
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

/// Storage for sessions. In memory today; a Postgres implementation can
/// replace it without touching the handlers.
#[async_trait]
pub trait SessionStore: Send + Sync {
    async fn load(&self, id: &str) -> Option<Session>;
    async fn save(&self, session: &Session);
    async fn delete(&self, id: &str);
}

#[derive(Default)]
pub struct InMemorySessions {
    map: RwLock<HashMap<String, Session>>,
}

#[async_trait]
impl SessionStore for InMemorySessions {
    async fn load(&self, id: &str) -> Option<Session> {
        let s = self.map.read().unwrap().get(id).cloned()?;
        if now() - s.created_at > MAX_AGE {
            self.map.write().unwrap().remove(id);
            return None;
        }
        Some(s)
    }

    async fn save(&self, session: &Session) {
        let mut map = self.map.write().unwrap();
        // Cheap sweep so abandoned sessions don't pile up.
        if map.len() > 1024 {
            let cutoff = now() - MAX_AGE;
            map.retain(|_, s| s.created_at > cutoff);
        }
        map.insert(session.id.clone(), session.clone());
    }

    async fn delete(&self, id: &str) {
        self.map.write().unwrap().remove(id);
    }
}

/// The request's session, shared between the middleware and handlers.
pub type SessionHandle = Arc<tokio::sync::Mutex<Session>>;

#[derive(Clone)]
pub struct SessionLayerState {
    pub store: Arc<dyn SessionStore>,
    pub secure_cookies: bool,
}

/// Loads the session named by the cookie (or starts a fresh one), makes it
/// available as a request extension, and saves it afterwards.
pub async fn session_middleware(
    State(st): State<SessionLayerState>,
    jar: CookieJar,
    mut req: Request,
    next: Next,
) -> (CookieJar, Response) {
    let cookie_id = jar.get(COOKIE).map(|c| c.value().to_string());
    let loaded = match &cookie_id {
        Some(id) => st.store.load(id).await,
        None => None,
    };
    let session = loaded.unwrap_or_default();
    let original_id = session.id.clone();
    let handle: SessionHandle = Arc::new(tokio::sync::Mutex::new(session));
    req.extensions_mut().insert(handle.clone());

    let resp = next.run(req).await;

    let session = handle.lock().await.clone();
    let mut jar = jar;
    if session.id != original_id {
        st.store.delete(&original_id).await;
    }
    if session.is_empty() {
        st.store.delete(&session.id).await;
        if cookie_id.is_some() {
            jar = jar.remove(Cookie::build(COOKIE).path("/"));
        }
    } else {
        st.store.save(&session).await;
        if cookie_id.as_deref() != Some(session.id.as_str()) {
            let cookie = Cookie::build((COOKIE, session.id.clone()))
                .path("/")
                .http_only(true)
                .same_site(SameSite::Lax)
                .secure(st.secure_cookies)
                .build();
            jar = jar.add(cookie);
        }
    }
    (jar, resp)
}
