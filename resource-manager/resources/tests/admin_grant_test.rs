mod common;
use common::fixtures::{node, user};
use resources::db::audit::AuditContext;
use resources::writer::IamWriter;
use sqlx::PgPool;

async fn writer(pool: &PgPool) -> IamWriter {
    IamWriter::new(common::login_to_pool(pool, "resource_manager").await)
        .await
        .unwrap()
}

#[sqlx::test(
    migrations = "./migrations",
    fixtures("nodes", "users", "grants", "devices")
)]
async fn admin_authority_follows_the_subtree(pool: PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let w = writer(&pool).await;
    // DF_USER is admin at the root: covers every node and the root itself.
    for n in [node::DATAFARM, node::COMPANY_A, node::CLIENT_A, node::CLIENT_B] {
        assert!(w.find_admin_grant(user::DF_USER, Some(&n)).await?.is_some());
    }
    assert!(w.find_admin_grant(user::DF_USER, None).await?.is_some());
    // BOB is admin at CompanyA: that node and everything below, but not above it.
    assert!(w.find_admin_grant(user::BOB, Some(&node::COMPANY_A)).await?.is_some());
    assert!(w.find_admin_grant(user::BOB, Some(&node::CLIENT_A)).await?.is_some());
    assert!(w.find_admin_grant(user::BOB, Some(&node::DATAFARM)).await?.is_none());
    assert!(w.find_admin_grant(user::BOB, Some(&node::CLIENT_B)).await?.is_some());
    assert!(w.find_admin_grant(user::BOB, None).await?.is_none());
    // TOM is only a manager: no admin authority anywhere.
    assert!(w.find_admin_grant(user::TOM, Some(&node::CLIENT_A)).await?.is_none());
    // Unknown user and users without grants.
    assert!(w.find_admin_grant("nobody", Some(&node::CLIENT_A)).await?.is_none());
    assert!(w.find_admin_grant(user::UNASSIGNED_USER, Some(&node::CLIENT_A)).await?.is_none());
    Ok(())
}

#[sqlx::test(
    migrations = "./migrations",
    fixtures("nodes", "users", "grants", "devices")
)]
async fn revoked_expired_and_disabled_lose_authority(pool: PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let w = writer(&pool).await;
    let ctx = AuditContext::system();

    // Expired.
    let gid = w.find_admin_grant(user::BOB, Some(&node::COMPANY_A)).await?.unwrap();
    let past = chrono::Utc::now() - chrono::Duration::hours(1);
    // Expiry can only be moved forward by the API, so expire through the database directly.
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT set_config('app.actor_id','system',true)").execute(&mut *tx).await?;
    sqlx::query("UPDATE iam.grants SET expires_at = $2, granted_at = $2 - interval '1 day' WHERE id = $1")
        .bind(gid).bind(past).execute(&mut *tx).await?;
    tx.commit().await?;
    assert!(w.find_admin_grant(user::BOB, Some(&node::COMPANY_A)).await?.is_none());

    // Revoked.
    let gid = w.find_admin_grant(user::DF_USER, Some(&node::CLIENT_A)).await?.unwrap();
    w.revoke_grant(&ctx, &gid).await?;
    assert!(w.find_admin_grant(user::DF_USER, Some(&node::CLIENT_A)).await?.is_none());
    Ok(())
}

#[sqlx::test(
    migrations = "./migrations",
    fixtures("nodes", "users", "grants", "devices")
)]
async fn disabled_admin_has_no_authority(pool: PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let w = writer(&pool).await;
    w.deactivate_user(&AuditContext::system(), user::BOB).await?;
    assert!(w.find_admin_grant(user::BOB, Some(&node::COMPANY_A)).await?.is_none());
    Ok(())
}
