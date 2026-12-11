mod common;
use resources::bootstrap::BootstrapInput;
use resources::writer::IamWriter;
use sqlx::PgPool;

fn input() -> BootstrapInput {
    BootstrapInput {
        root_name: "DataFarm".into(),
        admin_sub: "kc-datafarm-admin".into(),
        admin_email: "admin@example.invalid".into(),
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn bootstrap_creates_root_admin_and_grant_idempotently(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let w = IamWriter::new(common::login_to_pool(&pool, "resource_manager").await).await?;

    let first = w.bootstrap(&input()).await?;
    assert!(first.created_root && first.created_user && first.created_grant);

    let (status, home): (String, uuid::Uuid) =
        sqlx::query_as("SELECT status::text, home_node_id FROM iam.users WHERE id = 'kc-datafarm-admin'")
            .fetch_one(&pool)
            .await?;
    assert_eq!(status, "active");
    assert_eq!(home, first.root_id);

    let (role, by): (String, Option<String>) = sqlx::query_as(
        "SELECT role::text, granted_by FROM iam.grants WHERE user_id = 'kc-datafarm-admin' AND node_id = $1 AND revoked_at IS NULL",
    )
    .bind(first.root_id)
    .fetch_one(&pool)
    .await?;
    assert_eq!((role.as_str(), by), ("admin", None));

    let non_system: i64 =
        sqlx::query_scalar("SELECT count(*) FROM iam.audit_log WHERE actor_id IS NOT NULL")
            .fetch_one(&pool)
            .await?;
    assert_eq!(non_system, 0, "bootstrap is recorded as system");

    let second = w.bootstrap(&input()).await?;
    assert_eq!(second.root_id, first.root_id);
    assert!(!second.created_root && !second.created_user && !second.created_grant);
    let nodes: i64 = sqlx::query_scalar("SELECT count(*) FROM iam.nodes").fetch_one(&pool).await?;
    let grants: i64 = sqlx::query_scalar("SELECT count(*) FROM iam.grants").fetch_one(&pool).await?;
    assert_eq!((nodes, grants), (1, 1));
    Ok(())
}

#[sqlx::test(migrations = "./migrations")]
async fn bootstrap_adopts_an_existing_pending_user(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let w = IamWriter::new(common::login_to_pool(&pool, "resource_manager").await).await?;
    // The Keycloak webhook may have created the user before bootstrap ran.
    w.insert_user(
        &resources::db::audit::AuditContext::system(),
        &resources::db::users::NewUser { id: "kc-datafarm-admin".into(), email: "x@example.invalid".into() },
    )
    .await?;
    let out = w.bootstrap(&input()).await?;
    assert!(!out.created_user && out.created_grant);
    Ok(())
}
