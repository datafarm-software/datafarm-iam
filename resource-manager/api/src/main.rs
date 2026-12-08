use axum::Router;
use resources_api::routes::keycloak_events;

#[tokio::main]
async fn main() {
    let app = Router::new().route("/webhook", post(keycloak_webhook));

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3001").await.unwrap();
    println!("listening on http://0.0.0.0:3001/webhook");
    axum::serve(listener, app).await.unwrap();
}
