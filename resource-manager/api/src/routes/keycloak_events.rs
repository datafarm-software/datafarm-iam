use axum::{extract::State, http::StatusCode};
use resources::keycloak_event_processor::{KeyCloakEventsState, UserEvent, UserWebhook};
use tokio::sync::mpsc;
use utoipa_axum::{router::OpenApiRouter, routes};
// ---------------------------------------------------------------------------
// Router state and handler
// ---------------------------------------------------------------------------

pub fn kc_router(secret: String, tx: mpsc::Sender<UserEvent>) -> OpenApiRouter {
    OpenApiRouter::new()
        .routes(routes!(keycloak_user_event))
        .with_state(KeyCloakEventsState {
            secret: secret.into(),
            tx,
        })
}

// Keep your #[utoipa::path(...)] with the explicit request_body(content = String, ...)
#[utoipa::path(
    post,
    path = "/keycloak_user_event",
    params(("X-Keycloak-Signature" = String, Header, description = "HMAC-SHA256 of the body")),
    request_body(
        content = String,
        content_type = "application/json",
        description = "Keycloak Event Payload",
        ),
    responses(
        (status = StatusCode::OK, description = "Event accepted"),
        (status = StatusCode::UNAUTHORIZED, description = "Bad signature"),
        (status = StatusCode::BAD_REQUEST, description = "Bad signature"),
    )
)]
pub async fn keycloak_user_event(
    State(state): State<KeyCloakEventsState>,
    UserWebhook(event): UserWebhook,
) -> StatusCode {
    match state.tx.try_send(event) {
        Ok(()) => StatusCode::OK,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE, // queue full or worker gone
    }
}
