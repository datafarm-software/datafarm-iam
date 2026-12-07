use axum::{
    Router,
    body::Bytes,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use serde_json::Value;

async fn keycloak_webhook(headers: HeaderMap, body: Bytes) -> StatusCode {
    // Phase Two sends an HMAC-SHA256 of the body (keyed with the webhook secret)
    // in this header. Not verified here, just printed.
    let signature = headers
        .get("x-keycloak-signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("<none>");

    match serde_json::from_slice::<Value>(&body) {
        Ok(event) => {
            let event_type = event
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            println!("[keycloak-webhook] type={event_type} signature={signature}");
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
