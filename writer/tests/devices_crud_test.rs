mod common;
use crate::common::fixtures;
use chrono::DateTime;
use iam_writer::db::devices::{DeviceRequest, MoveDevice};
use iam_writer::error::Error;
use iam_writer::writer::IamWriter;
use sqlx::PgPool;
use uuid::uuid;

#[sqlx::test(migrations = "../migrations", fixtures("nodes"))]
async fn test_crud_devices(pool: PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let non_existent_id = uuid!("00000000-0000-0000-0000-000000000009");
    let writer = IamWriter::new(common::login_to_pool(&pool, "iam_writer").await).await?;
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
        .insert_device(&DeviceRequest {
            device_id: fixtures::device::DEV_1001.to_owned(),
            node_id: fixtures::node::CLIENT_A,
        })
        .await
        .expect("insert should return device");
    assert_eq!(device.device_id, fixtures::device::DEV_1001);
    assert_eq!(device.node_id, fixtures::node::CLIENT_A);
    assert!(device.created_at > DateTime::UNIX_EPOCH);
    //No duplicate devices. Not even on different nodes
    let err = writer
        .insert_device(&DeviceRequest {
            device_id: fixtures::device::DEV_1001.to_owned(),
            node_id: fixtures::node::CLIENT_B,
        })
        .await
        .expect_err("insert duplicate device should return error");
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected conflict error, got: {err:?}"
    );
    //UPDATE
    let moved_device = writer
        .move_device(&MoveDevice {
            device_id: fixtures::device::DEV_1001.to_owned(),
            node_id: fixtures::node::COMPANY_A,
        })
        .await
        .expect("valid move should return device");
    assert_eq!(moved_device.created_at, device.created_at);
    assert_eq!(moved_device.node_id, fixtures::node::COMPANY_A);

    let err = writer
        .move_device(&MoveDevice {
            device_id: "unknown device".to_owned(),
            node_id: fixtures::node::COMPANY_A,
        })
        .await
        .expect_err("move unknown device throws error");
    assert!(
        matches!(err, Error::NotFound),
        "expected not found error, got: {err:?}"
    );
    let err = writer
        .move_device(&MoveDevice {
            device_id: fixtures::device::DEV_1001.to_owned(),
            node_id: non_existent_id,
        })
        .await
        .expect_err("move device to unknown node throws error");
    assert!(
        matches!(err, Error::NotFound),
        "expected not found error, got: {err:?}"
    );
    //DELETE
    let device = writer
        .delete_device(&moved_device.device_id)
        .await
        .expect("delete should return device");
    assert_eq!(moved_device.created_at, device.created_at);
    assert_eq!(moved_device.node_id, fixtures::node::COMPANY_A);
    assert_eq!(moved_device.device_id, fixtures::device::DEV_1001);
    let device = writer
        .delete_device(&moved_device.device_id)
        .await
        .expect_err("delete on non existent should return error");
    assert!(
        matches!(err, Error::NotFound),
        "expected not found error, got: {err:?}"
    );
    Ok(())
}
