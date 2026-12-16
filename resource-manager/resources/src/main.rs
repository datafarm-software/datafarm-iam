use resources::bootstrap::BootstrapInput;
use resources::writer::IamWriter;
use sqlx::postgres::PgPoolOptions;

const USAGE: &str = "usage: resources bootstrap <root-name> <datafarm-admin-keycloak-sub> [admin-email]\n\
                     Reads DATABASE_URL from the environment (or .env).";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("bootstrap") if args.len() == 3 || args.len() == 4 => {
            let input = BootstrapInput {
                root_name: args[1].clone(),
                admin_sub: args[2].clone(),
                admin_email: args
                    .get(3)
                    .cloned()
                    .unwrap_or_else(|| "entity@datafarm.co.za".to_string()),
            };
            let url = std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL must be set")?;
            let pool = PgPoolOptions::new()
                .max_connections(2)
                .connect(&url)
                .await?;
            sqlx::migrate!("./migrations").run(&pool).await?;
            let out = IamWriter::new(pool).await?.bootstrap(&input).await?;
            println!(
                "root node {} (created: {}), admin user created: {}, root admin grant created: {}",
                out.root_id, out.created_root, out.created_user, out.created_grant
            );
            Ok(())
        }
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    }
}
