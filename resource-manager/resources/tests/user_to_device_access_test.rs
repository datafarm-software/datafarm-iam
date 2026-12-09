mod common;
use common::*;
use iam_reader::IamReader;
use resources::db::audit::AuditContext;
use resources::db::{
    devices::MoveDevice,
    grants::{NewGrant, Role},
    nodes::NewNode,
    users::NewUser,
};
use resources::writer::IamWriter;
use sqlx::PgPool;

#[sqlx::test(
    migrations = "./migrations",
    fixtures("nodes", "users", "grants", "devices")
)]
async fn test_access_restrictions(pool: PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let writer = IamWriter::new(common::login_to_pool(&pool, "resource_manager").await).await?;
    let ctx = AuditContext::system();
    let reader = IamReader::new(common::login_to_pool(&pool, "iam_reader").await).await?;
    // Create Sub Division's node
    let node = writer
        .insert_node(
            &ctx,
            &NewNode {
                parent_id: Some(fixtures::node::CLIENT_A),
                name: sub_division::node::SUB_DIVISION_NAME.to_owned(),
                tags: vec![sub_division::node::SUB_DIVISION_TAG.to_owned()],
                keycloak_org_id: None,
            },
        )
        .await
        .expect("insert should return node id");
    // Create Sub Division's user
    let user = writer
        .insert_user(
            &ctx,
            &NewUser {
                id: sub_division::user::DAN_ID.to_owned(),
                email: sub_division::user::DAN_EMAIL.to_owned(),
            },
        )
        .await?;
    // Placing the user activates them; without this they are pending and invisible to the reader
    writer.assign_home_node(&ctx, &user.id, &node.id).await?;

    // Move Device to Sub Division.
    writer
        .move_device(
            &ctx,
            &MoveDevice {
                device_id: fixtures::device::DEV_1001.to_owned(),
                node_id: node.id,
            },
        )
        .await?;

    // Assert everyone has access to device, except Dan because no grant yet.
    {
        let device_ids: Vec<String> = reader
            .accessible_devices(fixtures::user::DF_USER.to_owned())
            .await?;
        assert_eq!(device_ids, vec![fixtures::device::DEV_1001]);
    }
    {
        let device_ids: Vec<String> = reader
            .accessible_devices(fixtures::user::BOB.to_owned())
            .await?;
        assert_eq!(device_ids, vec![fixtures::device::DEV_1001]);
    }
    {
        let device_ids: Vec<String> = reader
            .accessible_devices(fixtures::user::TOM.to_owned())
            .await?;
        assert_eq!(device_ids, vec![fixtures::device::DEV_1001]);
    }
    {
        let device_ids: Vec<String> = reader.accessible_devices(user.id.clone()).await?;
        assert!(
            device_ids.is_empty(),
            "expected no accessible devices, got {device_ids:?}"
        )
    }
    // Grant Dan access to Sub Division devices
    writer
        .grant_user_access(
            &ctx,
            &NewGrant {
                user_id: &user.id,
                node_id: &node.id,
                role: Role::Member,
                granted_by: Some(fixtures::user::DF_USER),
                expires_at: None,
            },
        )
        .await?;
    {
        // Assert Dan now has access
        let device_ids: Vec<String> = reader.accessible_devices(user.id).await?;
        assert_eq!(device_ids, vec![fixtures::device::DEV_1001]);
    }
    {
        // Assert DF User still has access
        let device_ids: Vec<String> = reader
            .accessible_devices(fixtures::user::DF_USER.to_owned())
            .await?;
        assert_eq!(device_ids, vec![fixtures::device::DEV_1001]);
    }
    Ok(())
}
