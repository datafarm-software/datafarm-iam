use crate::error::Error;
use crate::writer::IamWriter;
use uuid::Uuid;

pub struct Device {
    pub device_id: String,
    pub node_id: Uuid,
}

impl IamWriter {
    pub async fn move_device(&self, d: &Device) -> Result<(), Error> {
        let mut conn = self.pool.acquire().await?;
        sqlx::query("UPDATE iam.devices SET node_id = $1 WHERE device_id = $2")
            .bind(d.node_id)
            .bind(&d.device_id)
            .execute(conn.as_mut())
            .await?;
        Ok(())
    }
}
