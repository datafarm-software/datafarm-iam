use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;
use std::sync::Arc;
use utoipa_axum::{router::OpenApiRouter, routes};

#[derive(Clone)]
struct KeyCloakEvents {
    secret: Arc<str>,
}

fn verify(secret: &[u8], body: &[u8], sig_hex: &str) -> bool {
    let Ok(sig) = hex::decode(sig_hex) else {
        return false;
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).unwrap();
    mac.update(body);
    mac.verify_slice(&sig).is_ok()
}

pub fn router(secret: String) -> OpenApiRouter {
    OpenApiRouter::new()
        .routes(routes!(keycloak_webhook))
        .with_state(WebhookState {
            secret: secret.into(),
        })
}

#[utoipa::path(
    post,
    path = "/keycloak",
    params(("X-Keycloak-Signature" = String, Header, description = "HMAC-SHA256 of the body")),
    responses(
        (status = 200, description = "Event accepted"),
        (status = 401, description = "Bad signature"),
    )
)]
async fn keycloak_webhook(
    State(state): State<KeyCloakEvents>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    // Phase Two sends an HMAC-SHA256 of the body (keyed with the webhook secret)
    // in this header.
    let sig = headers
        .get("x-keycloak-signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("<none>");
    if sig == "<none>" {
        return StatusCode::BAD_REQUEST;
    }
    if !verify(state.secret.as_bytes(), &body, sig) {
        return StatusCode::UNAUTHORIZED;
    }
    match serde_json::from_slice::<Value>(&body) {
        Ok(event) => {
            let event_type = event
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            println!("[keycloak-webhook] type={event_type}");
            println!(
                "{}",
                serde_json::to_string_pretty(&event).unwrap_or_default()
            );
        }
        Err(e) => {
            println!(
                "[keycloak-webhook] non-JSON body ({e}): {}",
                String::from_utf8_lossy(&body)
            );
        }
    }

    StatusCode::OK
}

#[tokio::main]
async fn main() {
    let app = Router::new().route("/webhook", post(keycloak_webhook));

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3001").await.unwrap();
    println!("listening on http://0.0.0.0:3001/webhook");
    axum::serve(listener, app).await.unwrap();
}
