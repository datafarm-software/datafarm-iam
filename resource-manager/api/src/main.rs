use axum::Router;
use resources::writer::IamWriter;
use resources_api::auth::{AppState, TokenVerifier};
use resources_api::routes::{admin_router, keycloak_events::kc_router};
use sqlx::{PgPool, postgres::PgPoolOptions};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use utoipa_swagger_ui::SwaggerUi;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        None | Some("serve") => {}
        Some("openapi") => return write_openapi(args),
        Some("-h" | "--help" | "help") => {
            print!("{USAGE}");
            return Ok(());
        }
        Some(other) => {
            eprintln!("unknown command `{other}`\n\n{USAGE}");
            std::process::exit(2);
        }
    }
    dotenvy::dotenv().ok();
    let (tx, rx) = mpsc::channel(1024);
    let kc_events_secret =
        std::env::var("KEYCLOAK_WEBHOOK_SECRET").expect("KEYCLOAK_WEBHOOK_SECRET must be set");
    let kc_events = kc_router(kc_events_secret, tx);
    let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    let pool: PgPool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&database_url)
        .await?;
    let writer = IamWriter::new(pool).await?;
    let writer_arc = Arc::new(writer);

    let issuer = std::env::var("KEYCLOAK_ISSUER").expect("KEYCLOAK_ISSUER must be set");
    let allowed_azp: Vec<String> = std::env::var("ADMIN_ALLOWED_AZP")
        .expect("ADMIN_ALLOWED_AZP must be set (comma-separated first-party client ids)")
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    assert!(!allowed_azp.is_empty(), "ADMIN_ALLOWED_AZP must not be empty");
    let state = AppState {
        writer: writer_arc.clone(),
        verifier: Arc::new(TokenVerifier::remote(issuer, allowed_azp)),
    };
    let (admin, openapi) = admin_router(state).split_for_parts();
    let app = Router::new()
        .merge(kc_events)
        .merge(admin)
        .merge(SwaggerUi::new("/swagger-ui").url("/api-docs/openapi.json", openapi));
    let worker = writer_arc.process_user_events(rx);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await.unwrap();
    println!("listening on http://0.0.0.0:8080");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    // serve() has returned: the router (and its tx clones) are dropped,
    // so the channel is closed and the worker drains what's queued.
    let _ = tokio::time::timeout(Duration::from_secs(5), worker).await;
    Ok(())
}

const USAGE: &str = "\
Usage: resources-api [COMMAND]

Commands:
  serve                 Run the API server (default)
  openapi [PATH]        Write the OpenAPI spec as JSON to PATH
                        (default: openapi.v1.json; `-` writes to stdout).
                        Needs no database or environment variables.
";

fn write_openapi(mut args: impl Iterator<Item = String>) -> Result<(), Box<dyn std::error::Error>> {
    let path = args.next().unwrap_or_else(|| "openapi.v1.json".into());
    if args.next().is_some() {
        eprintln!("openapi takes at most one PATH\n\n{USAGE}");
        std::process::exit(2);
    }
    // 4-space indent, matching the committed openapi.v1.json.
    let mut buf = Vec::new();
    let fmt = serde_json::ser::PrettyFormatter::with_indent(b"    ");
    let mut ser = serde_json::Serializer::with_formatter(&mut buf, fmt);
    serde::Serialize::serialize(&resources_api::routes::openapi(), &mut ser)?;
    let json = String::from_utf8(buf)?;
    if path == "-" {
        println!("{json}");
    } else {
        std::fs::write(&path, format!("{json}\n"))?;
        eprintln!("wrote {path}");
    }
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async { tokio::signal::ctrl_c().await.unwrap() };

    #[cfg(unix)]
    let term = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .unwrap()
            .recv()
            .await;
    };
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
}
