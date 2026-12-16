mod common;
use crate::common::fixtures;
use chrono::DateTime;
use resources::db::audit::AuditContext;
use resources::db::devices::{DeviceRequest, MoveDevice};
use resources::error::Error;
use resources::writer::IamWriter;
use sqlx::PgPool;
use uuid::uuid;

#[sqlx::test(
    migrations = "./migrations",
    fixtures("nodes", "users", "grants", "devices")
)]
async fn test_crud_devices(pool: PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let non_existent_id = uuid!("00000000-0000-0000-0000-000000000009");
    let new_device_id = "new device".to_owned();
    let writer = IamWriter::new(common::login_to_pool(&pool, "resource_manager").await).await?;
    let ctx = AuditContext::system();
    //Get non existent device returns NotFound
    let err = writer
        .get_device("unknown device")
        .await
        .expect_err("non existent device should return error");
    assert!(
        matches!(err, Error::NotFound),
        "expected not found error, got: {err:?}"
    );
    //Create
    let device = writer
        .insert_device(
            &ctx,
            &DeviceRequest {
                device_id: new_device_id.clone(),
                node_id: fixtures::node::CLIENT_A,
                name: None,
            },
        )
        .await
        .expect("insert should return device");
    assert_eq!(&device.device_id, &new_device_id);
    assert_eq!(device.node_id, fixtures::node::CLIENT_A);
    assert!(device.created_at > DateTime::UNIX_EPOCH);
    //No duplicate devices. Not even on different nodes
    let err = writer
        .insert_device(
            &ctx,
            &DeviceRequest {
                device_id: new_device_id.clone(),
                node_id: fixtures::node::CLIENT_B,
                name: None,
            },
        )
        .await
        .expect_err("insert duplicate device should return error");
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected conflict error, got: {err:?}"
    );
    //Insert on unknown node returns NotFound
    let err = writer
        .insert_device(
            &ctx,
            &DeviceRequest {
                device_id: "another device".to_owned(),
                node_id: non_existent_id,
                name: None,
            },
        )
        .await
        .expect_err("insert on unknown node should return error");
    assert!(
        matches!(err, Error::NotFound),
        "expected not found error, got: {err:?}"
    );
    //UPDATE
    let moved_device = writer
        .move_device(
            &ctx,
            &MoveDevice {
                device_id: new_device_id.clone(),
                node_id: fixtures::node::COMPANY_A,
            },
        )
        .await
        .expect("valid move should return device");
    assert_eq!(moved_device.created_at, device.created_at);
    assert_eq!(moved_device.node_id, fixtures::node::COMPANY_A);

    let err = writer
        .move_device(
            &ctx,
            &MoveDevice {
                device_id: "unknown device".to_owned(),
                node_id: fixtures::node::COMPANY_A,
            },
        )
        .await
        .expect_err("move unknown device throws error");
    assert!(
        matches!(err, Error::NotFound),
        "expected not found error, got: {err:?}"
    );
    let err = writer
        .move_device(
            &ctx,
            &MoveDevice {
                device_id: fixtures::device::DEV_1001.to_owned(),
                node_id: non_existent_id,
            },
        )
        .await
        .expect_err("move device to unknown node throws error");
    assert!(
        matches!(err, Error::NotFound),
        "expected not found error, got: {err:?}"
    );
    //DELETE
    let device = writer
        .delete_device(&ctx, &moved_device.device_id)
        .await
        .expect("delete should return device");
    assert_eq!(moved_device.created_at, device.created_at);
    assert_eq!(moved_device.node_id, fixtures::node::COMPANY_A);
    assert_eq!(moved_device.device_id, new_device_id.clone());
    let err = writer
        .delete_device(&ctx, &moved_device.device_id)
        .await
        .expect_err("delete on non existent should return error");
    assert!(
        matches!(err, Error::NotFound),
        "expected not found error, got: {err:?}"
    );
    //Add 2nd device back, for demonstrating listing behaviour. To follow
    writer
        .insert_device(
            &ctx,
            &DeviceRequest {
                device_id: new_device_id.clone(),
                node_id: fixtures::node::COMPANY_A,
                name: None,
            },
        )
        .await
        .expect("insert should return device");
    //Listing contains all devices direct to node, no subtree
    let devices = writer
        .get_node_devices(&fixtures::node::CLIENT_A)
        .await
        .expect("valid listing should return vec of devices");
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].device_id, fixtures::device::DEV_1001);
    let err = writer
        .get_node_devices(&non_existent_id)
        .await
        .expect_err("get devices on non existent node id should return err");
    assert!(
        matches!(err, Error::NotFound),
        "expected not found error, got: {err:?}"
    );
    // Differentiate between node doesnt exist and no devices on that node
    let devices = writer
        .get_node_devices(&fixtures::node::CLIENT_B)
        .await
        .expect("get nodes on existing node id should return vec");
    assert_eq!(devices.len(), 0);
    Ok(())
}
