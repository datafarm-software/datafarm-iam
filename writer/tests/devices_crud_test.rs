mod common;
use iam_writer::error::Error;
use iam_writer::writer::IamWriter;
use sqlx::PgPool;
use uuid::uuid;

#[sqlx::test(migrations = "../migrations", fixtures("nodes", "devices"))]
async fn test_crud_devices(pool: PgPool) -> Result<(), Box<dyn std::error::Error>> {
    let _non_existent_id = &uuid!("00000000-0000-0000-0000-000000000009");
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
    Ok(())
}
