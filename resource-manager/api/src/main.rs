use axum::Router;
use resources_api::routes::keycloak_events::kc_router;
use tokio::sync::mpsc;

#[tokio::main]
async fn main() {
    let kc_events_secret =
        std::env::var("KEYCLOAK_WEBHOOK_SECRET").expect("KEYCLOAK_WEBHOOK_SECRET must be set");
    let (tx, rx) = mpsc::channel(1024);
    let kc_events = kc_router(kc_events_secret, tx);
    let app = Router::new().merge(kc_events);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3001").await.unwrap();
    println!("listening on http://0.0.0.0:3001");
    axum::serve(listener, app).await.unwrap();
}
