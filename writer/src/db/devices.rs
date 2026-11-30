use crate::error::Error;
use crate::writer::IamWriter;
use chrono::{DateTime, Utc};
use uuid::Uuid;

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DeviceRequest {
    pub device_id: String,
    pub node_id: Uuid,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Device {
    pub device_id: String,
    pub node_id: Uuid,
    pub created_at: DateTime<Utc>,
}

impl IamWriter {
    pub async fn move_device(&self, d: &DeviceRequest) -> Result<(), Error> {
        let mut conn = self.pool.acquire().await?;
        sqlx::query("UPDATE iam.devices SET node_id = $1 WHERE device_id = $2")
            .bind(d.node_id)
            .bind(&d.device_id)
            .execute(conn.as_mut())
            .await?;
        Ok(())
    }

    pub async fn get_device(&self, device_id: &str) -> Result<Device, Error> {
        sqlx::query_as::<_, Device>("SELECT * FROM iam.devices WHERE device_id = $1")
            .bind(device_id)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| match e {
                sqlx::Error::RowNotFound => Error::NotFound,
                other => Error::Database(other),
            })
    }
}
