use ui::{app, config::Config};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();
    let cfg = Config::from_env().map_err(|e| format!("configuration error: {e}"))?;
    let listener = tokio::net::TcpListener::bind(cfg.bind).await?;
    println!("admin UI listening on http://{} (public URL {})", cfg.bind, cfg.public_url);
    axum::serve(listener, app(&cfg))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
