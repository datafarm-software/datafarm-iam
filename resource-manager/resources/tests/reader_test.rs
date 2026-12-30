mod common;
use common::*;
use iam_reader::{IamReader, OrgRef, Role, UserState};
use sqlx::PgPool;
use std::time::Duration;

async fn disable(pool: &PgPool, id: &str) {
    let w = resources::writer::IamWriter::new(common::login_to_pool(pool, "resource_manager").await)
        .await
        .unwrap();
    w.deactivate_user(&resources::db::audit::AuditContext::system(), id).await.unwrap();
}

async fn reader(pool: &PgPool) -> IamReader {
    IamReader::new(common::login_to_pool(pool, "iam_reader").await).await.unwrap()
}

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users", "grants", "devices"))]
async fn user_context_states_and_unknown(pool: PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let r = reader(&pool).await;
    let tom = r.user_context(fixtures::user::TOM).await?.expect("tom");
    assert_eq!(tom.state, UserState::Active);
    assert_eq!(tom.home_node_id, Some(fixtures::node::CLIENT_A));
    assert_eq!(tom.home_org_alias.as_deref(), Some(fixtures::node::CLIENT_A_ORG));

    let p = r.user_context(fixtures::user::PENDING_USER).await?.expect("pending");
    assert_eq!(p.state, UserState::Pending);
    assert_eq!(p.home_node_id, None);

    disable(&pool, fixtures::user::TOM).await;
    let d = r.user_context(fixtures::user::TOM).await?.expect("disabled");
    assert_eq!(d.state, UserState::Disabled);
    assert!(r.scope(fixtures::user::TOM).await?.is_empty());

    assert!(r.user_context("nobody").await?.is_none());
    Ok(())
}

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users", "grants", "devices"))]
async fn scope_roles_and_placement(pool: PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let r = reader(&pool).await;
    let scope = r.scope(fixtures::user::TOM).await?;
    assert_eq!(scope.len(), 1);
    assert_eq!(scope[0].role, Role::Manager);
    assert_eq!(scope[0].node_id, fixtures::node::CLIENT_A);

    assert_eq!(
        r.roles_on_device(fixtures::user::TOM, fixtures::device::DEV_1001).await?,
        Some(Role::Manager)
    );
    assert_eq!(r.roles_on_device(fixtures::user::TOM, "no-such-device").await?, None);
    assert!(Role::Admin > Role::Manager && Role::Manager > Role::Member);

    let place = r.device_placement(fixtures::device::DEV_1001).await?.expect("placed");
    assert_eq!(place.node_id, fixtures::node::CLIENT_A);
    assert_eq!(place.name, None);
    assert!(r.device_placement("no-such-device").await?.is_none());

    let w = resources::writer::IamWriter::new(common::login_to_pool(&pool, "resource_manager").await).await?;
    let ctx = resources::db::audit::AuditContext::system();
    w.update_device_name(&ctx, fixtures::device::DEV_1001, Some("Gate sensor")).await?;
    let named = r.device_placement(fixtures::device::DEV_1001).await?.expect("placed");
    assert_eq!(named.name.as_deref(), Some("Gate sensor"));

    let devs = r.accessible_devices_with_roles(fixtures::user::TOM).await?;
    assert!(devs.contains(&(fixtures::device::DEV_1001.to_string(), Role::Manager)));
    Ok(())
}

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users", "grants", "devices"))]
async fn org_of_users_and_devices(pool: PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let r = reader(&pool).await;
    let client_a = OrgRef {
        org_node_id: fixtures::node::CLIENT_A,
        parent_org_node_id: Some(fixtures::node::COMPANY_A),
    };
    assert_eq!(r.user_org(fixtures::user::TOM).await?, Some(client_a));
    assert_eq!(r.device_org(fixtures::device::DEV_1001).await?, Some(client_a));

    // DataFarm is not an organization in the fixtures.
    let company_a = OrgRef { org_node_id: fixtures::node::COMPANY_A, parent_org_node_id: None };
    assert_eq!(r.user_org(fixtures::user::BOB).await?, Some(company_a));
    assert_eq!(r.user_org(fixtures::user::DF_USER).await?, None);

    // A plain node resolves to the organization above it.
    let w = resources::writer::IamWriter::new(common::login_to_pool(&pool, "resource_manager").await).await?;
    let farm = uuid::Uuid::from_u128(0x99);
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SELECT set_config('app.actor_id', 'system', true);
         INSERT INTO iam.nodes (id, parent_id, name) VALUES ('{farm}', '{}', 'Farm');
         UPDATE iam.devices SET node_id = '{farm}' WHERE device_id = '{}';",
        fixtures::node::CLIENT_A,
        fixtures::device::DEV_1001,
    )))
    .execute(&w.pool)
    .await?;
    assert_eq!(r.device_org(fixtures::device::DEV_1001).await?, Some(client_a));

    assert_eq!(r.user_org(fixtures::user::PENDING_USER).await?, None);
    assert_eq!(r.user_org("nobody").await?, None);
    assert_eq!(r.device_org("no-such-device").await?, None);

    disable(&pool, fixtures::user::TOM).await;
    assert_eq!(r.user_org(fixtures::user::TOM).await?, Some(client_a));
    Ok(())
}

#[sqlx::test(migrations = "./migrations", fixtures("nodes", "users", "grants", "devices"))]
async fn change_stream_delivers_notifications(pool: PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let r = reader(&pool).await;
    let mut stream = r.changes().await?;
    disable(&pool, fixtures::user::TOM).await;
    let change = tokio::time::timeout(Duration::from_secs(5), stream.next()).await??;
    assert_eq!(change.entity, "user");
    assert_eq!(change.op, "U");
    assert_eq!(change.id.as_deref(), Some(fixtures::user::TOM));
    Ok(())
}
