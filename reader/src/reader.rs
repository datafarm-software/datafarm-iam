use crate::error::Error;
use crate::types::*;
use chrono::{DateTime, Utc};
use sqlx::postgres::PgListener;
use sqlx::{Connection, PgPool};
use uuid::Uuid;

const CHANNEL: &str = "iam_v1_changes";

pub struct IamReader {
    pool: PgPool,
}

/// Notifications from `iam_v1_changes`. Notifications sent while disconnected are lost:
/// after an `Err` from `next`, treat any cache as stale.
pub struct ChangeStream {
    listener: PgListener,
}

impl ChangeStream {
    pub async fn next(&mut self) -> Result<Change, Error> {
        loop {
            let n = self.listener.recv().await?;
            if let Ok(change) = serde_json::from_str(n.payload()) {
                return Ok(change);
            }
            // Unknown payload shape: ignore (the contract is additive-only).
        }
    }
}

impl IamReader {
    pub async fn new(pool: PgPool) -> Result<Self, Error> {
        let mut conn = pool.acquire().await?;
        conn.ping().await?;
        Ok(Self { pool })
    }

    /// `None` = unknown subject.
    pub async fn user_context(&self, sub: &str) -> Result<Option<UserContext>, Error> {
        let row: Option<(String, String, Option<Uuid>, Option<String>)> = sqlx::query_as(
            "SELECT user_id, state, home_node_id, home_org_alias FROM iam_api_v1.user_context($1)",
        )
        .bind(sub)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|(user_id, state, home_node_id, home_org_alias)| {
            Ok(UserContext { user_id, state: UserState::parse(&state)?, home_node_id, home_org_alias })
        })
        .transpose()
    }

    pub async fn scope(&self, user_id: &str) -> Result<Vec<ScopeEntry>, Error> {
        let rows: Vec<(Uuid, Uuid, String, String, Option<DateTime<Utc>>)> = sqlx::query_as(
            "SELECT grant_id, node_id, node_path, role, expires_at FROM iam_api_v1.scope($1)",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(grant_id, node_id, node_path, role, expires_at)| {
                Ok(ScopeEntry { grant_id, node_id, node_path, role: Role::parse(&role)?, expires_at })
            })
            .collect()
    }

    /// Highest role on the device; `None` = no access.
    pub async fn roles_on_device(&self, user_id: &str, device_id: &str) -> Result<Option<Role>, Error> {
        let role: Option<String> =
            sqlx::query_scalar("SELECT r FROM iam_api_v1.roles_on_device($1, $2) r")
                .bind(user_id)
                .bind(device_id)
                .fetch_optional(&self.pool)
                .await?;
        role.as_deref().map(Role::parse).transpose()
    }

    pub async fn accessible_devices(&self, user_id: String) -> Result<Vec<String>, Error> {
        Ok(self.accessible_devices_with_roles(&user_id).await?.into_iter().map(|(d, _)| d).collect())
    }

    pub async fn accessible_devices_with_roles(&self, user_id: &str) -> Result<Vec<(String, Role)>, Error> {
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT device_id, role FROM iam_api_v1.accessible_devices($1)")
                .bind(user_id)
                .fetch_all(&self.pool)
                .await?;
        rows.into_iter().map(|(d, r)| Ok((d, Role::parse(&r)?))).collect()
    }

    pub async fn device_placement(&self, device_id: &str) -> Result<Option<DevicePlacement>, Error> {
        let row: Option<(String, Uuid, String, Option<String>)> = sqlx::query_as(
            "SELECT device_id, node_id, node_path, name FROM iam_api_v1.device_placement WHERE device_id = $1",
        )
        .bind(device_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|(device_id, node_id, node_path, name)| DevicePlacement { device_id, node_id, node_path, name }))
    }

    /// The user's organization. `None` = unknown subject, no home node, or no organization above it.
    /// Answers for disabled users too: this attributes usage and grants no access.
    pub async fn user_org(&self, sub: &str) -> Result<Option<OrgRef>, Error> {
        self.org("SELECT org_node_id, parent_org_node_id FROM iam_api_v1.user_org($1)", sub).await
    }

    /// The device's organization. `None` = unplaced device, or no organization above it.
    pub async fn device_org(&self, device_id: &str) -> Result<Option<OrgRef>, Error> {
        self.org("SELECT org_node_id, parent_org_node_id FROM iam_api_v1.device_org($1)", device_id).await
    }

    async fn org(&self, query: &'static str, id: &str) -> Result<Option<OrgRef>, Error> {
        let row: Option<(Uuid, Option<Uuid>)> =
            sqlx::query_as(query).bind(id).fetch_optional(&self.pool).await?;
        Ok(row.map(|(org_node_id, parent_org_node_id)| OrgRef { org_node_id, parent_org_node_id }))
    }

    pub async fn changes(&self) -> Result<ChangeStream, Error> {
        let mut listener = PgListener::connect_with(&self.pool).await?;
        listener.listen(CHANNEL).await?;
        Ok(ChangeStream { listener })
    }
}
