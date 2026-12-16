use crate::db::{audit, audit::AuditContext};
use crate::error::Error;
use crate::writer::IamWriter;
use chrono::{DateTime, Utc};
use uuid::Uuid;

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DeviceRequest {
    pub device_id: String,
    pub node_id: Uuid,
    pub name: Option<String>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Device {
    pub device_id: String,
    pub node_id: Uuid,
    pub name: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct MoveDevice {
    pub device_id: String,
    pub node_id: Uuid,
}

impl IamWriter {
    pub async fn move_device(&self, ctx: &AuditContext, d: &MoveDevice) -> Result<Device, Error> {
        let mut tx = audit::begin(&self.pool, ctx).await?;
        let device = sqlx::query_as::<_, Device>(
            "UPDATE iam.devices SET node_id = $1 WHERE device_id = $2 RETURNING *",
        )
        .bind(d.node_id)
        .bind(&d.device_id)
        .fetch_one(tx.as_mut())
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(db) if db.is_unique_violation() => {
                Error::Conflict("this device already exists")
            }
            sqlx::Error::Database(db)
                if db.is_foreign_key_violation()
                    && db.constraint() == Some("devices_node_id_fkey") =>
            {
                Error::NotFound
            }
            sqlx::Error::RowNotFound => Error::NotFound,
            other => Error::Database(other),
        })?;
        tx.commit().await?;
        Ok(device)
    }

    pub async fn get_device(&self, device_id: &str) -> Result<Device, Error> {
        let device = sqlx::query_as::<_, Device>("SELECT * FROM iam.devices WHERE device_id = $1")
            .bind(device_id)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| match e {
                sqlx::Error::RowNotFound => Error::NotFound,
                other => Error::Database(other),
            })?;
        Ok(device)
    }

    pub async fn insert_device(
        &self,
        ctx: &AuditContext,
        device: &DeviceRequest,
    ) -> Result<Device, Error> {
        let mut tx = audit::begin(&self.pool, ctx).await?;
        let device = sqlx::query_as::<_, Device>(
            "INSERT INTO iam.devices (device_id, node_id, name) VALUES ($1, $2, $3) RETURNING *",
        )
        .bind(&device.device_id)
        .bind(device.node_id)
        .bind(&device.name)
        .fetch_one(tx.as_mut())
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(db) if db.is_unique_violation() => {
                Error::Conflict("this device already exists")
            }
            sqlx::Error::Database(db)
                if db.is_foreign_key_violation()
                    && db.constraint() == Some("devices_node_id_fkey") =>
            {
                Error::NotFound
            }
            sqlx::Error::RowNotFound => Error::NotFound,
            other => Error::Database(other),
        })?;
        tx.commit().await?;
        Ok(device)
    }

    pub async fn update_device_name(
        &self,
        ctx: &AuditContext,
        device_id: &str,
        name: Option<&str>,
    ) -> Result<Device, Error> {
        let mut tx = audit::begin(&self.pool, ctx).await?;
        let device = sqlx::query_as::<_, Device>(
            "UPDATE iam.devices SET name = $2 WHERE device_id = $1 RETURNING *",
        )
        .bind(device_id)
        .bind(name)
        .fetch_one(tx.as_mut())
        .await
        .map_err(|e| match e {
            sqlx::Error::RowNotFound => Error::NotFound,
            other => Error::Database(other),
        })?;
        tx.commit().await?;
        Ok(device)
    }

    pub async fn delete_device(
        &self,
        ctx: &AuditContext,
        device_id: &str,
    ) -> Result<Device, Error> {
        let mut tx = audit::begin(&self.pool, ctx).await?;
        let device =
            sqlx::query_as::<_, Device>("DELETE FROM iam.devices WHERE device_id = $1 RETURNING *")
                .bind(device_id)
                .fetch_one(tx.as_mut())
                .await
                .map_err(|e| match e {
                    sqlx::Error::RowNotFound => Error::NotFound,
                    other => Error::Database(other),
                })?;
        tx.commit().await?;
        Ok(device)
    }

    pub async fn get_node_devices(&self, node_id: &Uuid) -> Result<Vec<Device>, Error> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(tx.as_mut())
            .await?;
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM iam.nodes WHERE id = $1)")
                .bind(node_id)
                .fetch_one(tx.as_mut())
                .await?;
        if !exists {
            return Err(Error::NotFound);
        }
        let devices = sqlx::query_as::<_, Device>("SELECT * FROM iam.devices WHERE node_id = $1")
            .bind(node_id)
            .fetch_all(tx.as_mut())
            .await
            .map_err(|e| match e {
                sqlx::Error::RowNotFound => Error::NotFound,
                other => Error::Database(other),
            })?;
        tx.commit().await?;
        Ok(devices)
    }
}
