mod common;
use common::*;
use resources::db::audit::AuditContext;
use resources::db::grants::{NewGrant, Role};
use resources::error::Error;
use resources::writer::IamWriter;
use sqlx::PgPool;

async fn writer(pool: &PgPool) -> IamWriter {
    IamWriter::new(common::login_to_pool(pool, "resource_manager").await)
        .await
        .unwrap()
}

fn grant<'a>(user: &'a str, node: &'a uuid::Uuid, role: Role) -> NewGrant<'a> {
    NewGrant {
        user_id: user,
        node_id: node,
        role,
        granted_by: Some(fixtures::user::DF_USER),
        expires_at: None,
    }
}

#[sqlx::test(
    migrations = "./migrations",
    fixtures("nodes", "users", "grants", "devices")
)]
async fn grant_above_home_is_rejected(pool: PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let w = writer(&pool).await;
    let ctx = AuditContext::system();
    // Tom is homed at ClientA; CompanyA is its parent.
    let err = w
        .grant_user_access(
            &ctx,
            &grant(
                fixtures::user::TOM,
                &fixtures::node::COMPANY_A,
                Role::Member,
            ),
        )
        .await
        .expect_err("grant above home must fail");
    assert!(
        matches!(err, resources::error::Error::Conflict(_)),
        "{err:?}"
    );
    // A sibling is also outside the home subtree.
    w.grant_user_access(
        &ctx,
        &grant(fixtures::user::TOM, &fixtures::node::CLIENT_B, Role::Member),
    )
    .await
    .expect_err("grant on sibling must fail");
    Ok(())
}

#[sqlx::test(
    migrations = "./migrations",
    fixtures("nodes", "users", "grants", "devices")
)]
async fn grant_for_user_without_home_is_rejected(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let w = writer(&pool).await;
    let err = w
        .grant_user_access(
            &AuditContext::system(),
            &grant(
                fixtures::user::PENDING_USER,
                &fixtures::node::CLIENT_A,
                Role::Member,
            ),
        )
        .await
        .expect_err("pending user has no home");
    assert!(
        matches!(err, resources::error::Error::Conflict(_)),
        "{err:?}"
    );
    Ok(())
}

#[sqlx::test(
    migrations = "./migrations",
    fixtures("nodes", "users", "grants", "devices")
)]
async fn one_active_grant_per_user_and_node(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let w = writer(&pool).await;
    let ctx = AuditContext::system();
    // Tom already holds manager on ClientA; a different role still conflicts.
    let err = w
        .grant_user_access(
            &ctx,
            &grant(fixtures::user::TOM, &fixtures::node::CLIENT_A, Role::Admin),
        )
        .await
        .expect_err("second active grant must conflict");
    assert!(matches!(err, Error::Conflict(_)), "{err:?}");
    Ok(())
}

#[sqlx::test(
    migrations = "./migrations",
    fixtures("nodes", "users", "grants", "devices")
)]
async fn contract_is_v1_0_with_single_highest_role(
    pool: PgPool,
) -> Result<(), Box<dyn std::error::Error>> {
    let w = writer(&pool).await;
    // Bob: admin on CompanyA (fixture) plus a lower member grant on ClientA.
    w.grant_user_access(
        &AuditContext::system(),
        &grant(fixtures::user::BOB, &fixtures::node::CLIENT_A, Role::Member),
    )
    .await?;
    let r = common::login_to_pool(&pool, "iam_reader").await;

    let (major, minor): (i32, i32) = sqlx::query_as("SELECT major, minor FROM iam_api_v1.meta")
        .fetch_one(&r)
        .await?;
    assert_eq!((major, minor), (1, 0));

    let roles: Vec<String> = sqlx::query_scalar("SELECT * FROM iam_api_v1.roles_on_device($1, $2)")
        .bind(fixtures::user::BOB)
        .bind(fixtures::device::DEV_1001)
        .fetch_all(&r)
        .await?;
    assert_eq!(roles, vec!["admin".to_string()]);

    let devices: Vec<(String, String)> =
        sqlx::query_as("SELECT device_id, role FROM iam_api_v1.accessible_devices($1)")
            .bind(fixtures::user::BOB)
            .fetch_all(&r)
            .await?;
    let ids: std::collections::HashSet<_> = devices.iter().map(|d| &d.0).collect();
    assert_eq!(ids.len(), devices.len(), "one row per device");
    assert!(devices.iter().all(|d| d.1 == "admin"));
    Ok(())
}

#[sqlx::test(
    migrations = "./migrations",
    fixtures("nodes", "users", "grants", "devices")
)]
async fn user_context_reports_state(pool: PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let r = common::login_to_pool(&pool, "iam_reader").await;
    let state = |u: &'static str| {
        let r = r.clone();
        async move {
            sqlx::query_scalar::<_, String>("SELECT state FROM iam_api_v1.user_context($1)")
                .bind(u)
                .fetch_optional(&r)
                .await
                .unwrap()
        }
    };
    assert_eq!(state(fixtures::user::TOM).await.as_deref(), Some("active"));
    assert_eq!(
        state(fixtures::user::PENDING_USER).await.as_deref(),
        Some("pending")
    );
    assert_eq!(state("no-such-sub").await, None);

    let w = writer(&pool).await;
    w.deactivate_user(&AuditContext::system(), fixtures::user::TOM)
        .await?;
    assert_eq!(
        state(fixtures::user::TOM).await.as_deref(),
        Some("disabled")
    );
    Ok(())
}

#[sqlx::test(
    migrations = "./migrations",
    fixtures("nodes", "users", "grants", "devices")
)]
async fn audit_records_azp(pool: PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let w = writer(&pool).await;
    let ctx = AuditContext::system().azp("datafarm-admin-ui");
    w.grant_user_access(
        &ctx,
        &grant(fixtures::user::BOB, &fixtures::node::CLIENT_B, Role::Member),
    )
    .await?;
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM iam.audit_log WHERE azp = 'datafarm-admin-ui'")
            .fetch_one(&pool)
            .await?;
    assert!(n >= 1);
    Ok(())
}
