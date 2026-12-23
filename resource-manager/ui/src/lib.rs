//! DataFarm admin UI: a server-rendered front end for the resource-manager
//! admin API. It acts as the logged-in user (ADR 0003) and has no database.

pub mod api;
pub mod config;
pub mod error;
mod handlers;
pub mod oidc;
pub mod pages;
pub mod session;
mod util;
mod web;

use std::{sync::Arc, time::Duration};

use axum::{
    Router, middleware,
    routing::{get, post},
};

use crate::{
    api::ApiClient,
    config::Config,
    oidc::OidcClient,
    session::{InMemorySessions, SessionLayerState, SessionStore, session_middleware},
};

#[derive(Clone)]
pub struct AppState {
    pub oidc: Arc<OidcClient>,
    pub api: ApiClient,
}

impl AppState {
    pub fn new(cfg: &Config) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("http client");
        Self {
            oidc: Arc::new(OidcClient::new(cfg.clone(), http.clone())),
            api: ApiClient::new(cfg.api_base_url.clone(), http),
        }
    }
}

pub fn app(cfg: &Config) -> Router {
    app_with(cfg, AppState::new(cfg), Arc::new(InMemorySessions::default()))
}

pub fn app_with(cfg: &Config, state: AppState, store: Arc<dyn SessionStore>) -> Router {
    Router::new()
        .route("/", get(handlers::home))
        .route("/users/pending", get(handlers::pending))
        .route("/users/{id}/place", post(handlers::place_user))
        .route("/devices/move", post(handlers::move_devices))
        .route("/nodes/{id}", get(handlers::node))
        .route("/nodes/{id}/children", post(handlers::create_child))
        .route("/nodes/{id}/rename", post(handlers::rename_node))
        .route("/nodes/{id}/delete", post(handlers::delete_node))
        .route("/nodes/{id}/grants", post(handlers::create_grant))
        .route("/grants/{id}/expiry", post(handlers::change_expiry))
        .route("/grants/{id}/revoke", post(handlers::revoke_grant))
        .route("/login", get(handlers::login))
        .route("/auth/callback", get(handlers::callback))
        .route("/logout", post(handlers::logout))
        .route("/static/app.css", get(handlers::css))
        .route("/static/app.js", get(handlers::js))
        .route("/static/logo-icon.svg", get(handlers::logo))
        .route("/favicon.ico", get(handlers::favicon))
        .with_state(state)
        // Layers run outside-in: session, then error/redirect finishing, then CSRF.
        .layer(middleware::from_fn(web::csrf_middleware))
        .layer(middleware::from_fn(web::finish_middleware))
        .layer(middleware::from_fn_with_state(
            SessionLayerState { store, secure_cookies: cfg.secure_cookies() },
            session_middleware,
        ))
}
