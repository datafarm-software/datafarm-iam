use crate::db::{audit, audit::AuditContext};
use crate::error::Error;
use crate::writer::IamWriter;
use chrono::{DateTime, Utc};
use uuid::Uuid;

/// Mirrors CHECK (role IN ('admin', 'manager', 'member')) on iam.grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::Type)]
#[sqlx(type_name = "text", rename_all = "lowercase")]
pub enum Role {
    Admin,
    Manager,
    Member,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Manager => "manager",
            Role::Member => "member",
        }
    }
}

/// Input for creating a grant. id and granted_at are filled in by the database.
/// `granted_by` None = system / bootstrap. This is the grant's own record of who granted
/// it. The audit actor comes from the `AuditContext` and can differ (for example support
/// staff acting on behalf of a tenant admin).
#[derive(Debug, Clone)]
pub struct NewGrant<'a> {
    pub user_id: &'a str,
    pub node_id: &'a Uuid,
    pub role: Role,
    pub granted_by: Option<&'a str>,
    /// None = never expires.
    pub expires_at: Option<DateTime<Utc>>,
}

/// The only editable part of a grant is its expiry. (user, node, role) is the grant's
/// identity: to change any of those, revoke it and create a new one.
#[derive(Debug, Clone)]
pub struct UpdateGrant<'a> {
    pub id: &'a Uuid,
    /// The new expiry. None = never expires (this sets the column to NULL).
    pub expires_at: Option<&'a DateTime<Utc>>,
}

/// A full row of iam.grants.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Grant {
    pub id: Uuid,
    pub user_id: String,
    pub node_id: Uuid,
    pub role: Role,
    pub granted_by: Option<String>,
    pub granted_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

impl IamWriter {
    pub async fn grant_user_access(
        &self,
        ctx: &AuditContext,
        g: &NewGrant<'_>,
    ) -> Result<Grant, Error> {
        let mut tx = audit::begin(&self.pool, ctx).await?;
        let grant = sqlx::query_as::<_, Grant>(
            "INSERT INTO iam.grants (user_id, node_id, role, granted_by, expires_at)\
        VALUES ($1, $2, $3, $4, $5)
        RETURNING *",
        )
        .bind(g.user_id)
        .bind(g.node_id)
        .bind(g.role)
        .bind(g.granted_by)
        .bind(g.expires_at)
        .fetch_one(tx.as_mut())
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(db) if db.is_unique_violation() => {
                Error::Conflict("an active grant for this user and node exists")
            }
            sqlx::Error::Database(db) if db.is_foreign_key_violation() => Error::NotFound,
            // grants_below_home trigger (SQLSTATE 23514): access flows only downward.
            sqlx::Error::Database(db) if db.is_check_violation() => {
                Error::Conflict("grant node must be at or below the user's home node")
            }
            other => Error::Database(other),
        })?;
        tx.commit().await?;
        Ok(grant)
    }

    pub async fn get_grant(&self, grant_id: &Uuid) -> Result<Grant, Error> {
        match sqlx::query_as::<_, Grant>(
            "SELECT *            
            FROM iam.grants WHERE id = $1",
        )
        .bind(grant_id)
        .fetch_one(&self.pool)
        .await
        {
            Ok(grant) => Ok(grant),
            Err(sqlx::Error::RowNotFound) => Err(Error::NotFound),
            Err(e) => Err(Error::Database(e)),
        }
    }

    /// The authority check behind the admin API: returns the id of an active `admin`
    /// grant that lets `user_id` administer `node_id`, i.e. one held on the node itself
    /// or on an ancestor. When several qualify, the one highest in the tree wins.
    ///
    /// `node_id = None` asks for admin on a root node, which is what actions that belong
    /// to no node (such as listing pending users) require.
    ///
    /// Only active users count: a pending or disabled user has no authority, whatever
    /// grants remain on file. Revoked and expired grants never count.
    pub async fn find_admin_grant(
        &self,
        user_id: &str,
        node_id: Option<&Uuid>,
    ) -> Result<Option<Uuid>, Error> {
        let id = sqlx::query_scalar::<_, Uuid>(
            "SELECT g.id
               FROM iam.grants g
               JOIN iam.users u ON u.id = g.user_id AND u.status = 'active'
               JOIN iam.nodes gn ON gn.id = g.node_id
              WHERE g.user_id = $1
                AND g.role = 'admin'
                AND g.revoked_at IS NULL
                AND (g.expires_at IS NULL OR g.expires_at > now())
                AND CASE WHEN $2::uuid IS NULL
                         THEN gn.parent_id IS NULL
                         ELSE EXISTS (SELECT 1 FROM iam.nodes t
                                       WHERE t.id = $2 AND t.path <@ gn.path)
                    END
              ORDER BY nlevel(gn.path), g.id
              LIMIT 1",
        )
        .bind(user_id)
        .bind(node_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(id)
    }

    pub async fn get_user_grants(
        &self,
        user_id: &str,
        active_only: bool,
    ) -> Result<Vec<Grant>, Error> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(tx.as_mut())
            .await?;
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM iam.users WHERE id = $1)")
                .bind(user_id)
                .fetch_one(tx.as_mut())
                .await?;
        if !exists {
            return Err(Error::NotFound);
        }
        let query = if active_only {
            sqlx::query_as::<_, Grant>(
                "SELECT *
    FROM iam.grants WHERE user_id = $1 
    AND revoked_at IS NULL
  AND (expires_at IS NULL OR expires_at > now())",
            )
        } else {
            sqlx::query_as::<_, Grant>(
                "SELECT *
    FROM iam.grants WHERE user_id = $1",
            )
        };
        let grants = query.bind(user_id).fetch_all(&self.pool).await?;
        Ok(grants)
    }

    pub async fn get_node_grants(
        &self,
        node_id: &Uuid,
        active_only: bool,
    ) -> Result<Vec<Grant>, Error> {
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
        let query = if active_only {
            sqlx::query_as::<_, Grant>(
                "SELECT *
                FROM iam.grants WHERE node_id = $1
                AND revoked_at IS NULL
                AND (expires_at IS NULL OR expires_at > now())",
            )
        } else {
            sqlx::query_as::<_, Grant>(
                "SELECT *
                FROM iam.grants WHERE node_id = $1",
            )
        };
        let grants = query.bind(node_id).fetch_all(&self.pool).await?;
        Ok(grants)
    }

    pub async fn update_grant(
        &self,
        ctx: &AuditContext,
        grant: &UpdateGrant<'_>,
    ) -> Result<Grant, Error> {
        let mut tx = audit::begin(&self.pool, ctx).await?;
        let updated = sqlx::query_as::<_, Grant>(
            "UPDATE iam.grants
            SET expires_at = $1
            WHERE id = $2
            RETURNING *",
        )
        .bind(grant.expires_at)
        .bind(grant.id)
        .fetch_one(tx.as_mut())
        .await
        .map_err(|e| match e {
            sqlx::Error::RowNotFound => Error::NotFound,
            other => Error::Database(other),
        })?;
        tx.commit().await?;
        Ok(updated)
    }

    pub async fn revoke_grant(&self, ctx: &AuditContext, grant_id: &Uuid) -> Result<Grant, Error> {
        let mut tx = audit::begin(&self.pool, ctx).await?;
        let revoked_at: Option<DateTime<Utc>> =
            sqlx::query_scalar("SELECT revoked_at FROM iam.grants WHERE id = $1 FOR UPDATE")
                .bind(grant_id)
                .fetch_one(tx.as_mut())
                .await
                .map_err(|e| match e {
                    sqlx::Error::RowNotFound => Error::NotFound,
                    other => Error::Database(other),
                })?;
        if revoked_at.is_some() {
            return Err(Error::Conflict("grant already revoked"));
        }
        let grant = match sqlx::query_as::<_, Grant>(
            "UPDATE iam.grants
            SET revoked_at = $1
            WHERE id = $2
            RETURNING *",
        )
        .bind(chrono::Utc::now())
        .bind(grant_id)
        .fetch_one(tx.as_mut())
        .await
        {
            Ok(grant) => grant,
            Err(sqlx::Error::RowNotFound) => return Err(Error::NotFound),
            Err(e) => return Err(Error::Database(e)),
        };
        tx.commit().await?;
        Ok(grant)
    }
}

/// A grant as shown on a node: either held at the node itself or inherited from an
/// ancestor. `node_id` is the node the grant was made on.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct NodeGrant {
    pub id: Uuid,
    pub node_id: Uuid,
    pub user_id: String,
    pub email: String,
    pub role: Role,
    pub granted_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub expired: bool,
}

impl IamWriter {
    /// Grants at `node_id` and at every ancestor of it, with the grantee's email.
    /// Revoked grants are omitted; expired ones are returned with `expired = true`.
    /// `Error::NotFound` if the node doesn't exist.
    pub async fn get_node_grants_inherited(&self, node_id: &Uuid) -> Result<Vec<NodeGrant>, Error> {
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
        let grants = sqlx::query_as::<_, NodeGrant>(
            "SELECT g.id, g.node_id, g.user_id, u.email, g.role, g.granted_at, g.expires_at,
                    (g.expires_at IS NOT NULL AND g.expires_at <= now()) AS expired
               FROM iam.grants g
               JOIN iam.users u ON u.id = g.user_id
               JOIN iam.nodes gn ON gn.id = g.node_id
               JOIN iam.nodes target ON target.id = $1
              WHERE gn.path @> target.path
                AND g.revoked_at IS NULL
              ORDER BY nlevel(gn.path), u.email, g.role, g.id",
        )
        .bind(node_id)
        .fetch_all(tx.as_mut())
        .await?;
        tx.commit().await?;
        Ok(grants)
    }
}
