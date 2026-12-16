use crate::db::{audit, audit::AuditContext};
use crate::error::Error;
use crate::writer::IamWriter;
use chrono::{DateTime, Utc};
use uuid::Uuid;

/// Mirrors the Postgres enum iam.user_status.
///
/// Lifecycle:
///   insert_user          -> Pending  (no home node yet)
///   assign_home_node     -> Pending becomes Active; Active/Disabled keep their status
///   deactivate_user      -> Disabled (allowed from any state)
///
/// The database enforces that an Active user always has a home node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::Type)]
#[sqlx(type_name = "iam.user_status", rename_all = "lowercase")]
pub enum UserStatus {
    Pending,
    Active,
    Disabled,
}

/// Input for creating a user. Users arrive from Keycloak without any knowledge
/// of the node tree, so they are always created `pending` with no home node.
/// id and created_at are filled in by the database.
#[derive(Debug, Clone)]
pub struct NewUser {
    pub id: String,
    pub email: String,
}

/// Profile fields that Keycloak owns. Status and home node are deliberately
/// absent: they only change through `assign_home_node` and `deactivate_user`,
/// so a user can't be marked active without a node.
#[derive(Debug, Clone)]
pub struct UpdateUser {
    pub id: String,
    pub email: Option<String>,
}

/// A full row of iam.users, as returned by `INSERT ... RETURNING` or a SELECT.
/// `home_node_id` is None only while the user is pending (or was disabled
/// before ever being placed).
#[derive(Debug, Clone, Eq, PartialEq, sqlx::FromRow)]
pub struct User {
    pub id: String, // the Keycloak user id (token `sub`), assigned by Keycloak,
    pub email: String,
    pub home_node_id: Option<Uuid>,
    pub status: UserStatus,
    pub created_at: DateTime<Utc>,
}

fn map_user_error(e: sqlx::Error) -> Error {
    match e {
        sqlx::Error::Database(db) if db.is_unique_violation() => {
            Error::Conflict("a user with this keycloak sub already exists")
        }
        sqlx::Error::Database(db)
            if db.is_foreign_key_violation()
                && db.constraint() == Some("users_home_node_id_fkey") =>
        {
            Error::NotFound
        }
        sqlx::Error::RowNotFound => Error::NotFound,
        other => Error::Database(other),
    }
}

impl IamWriter {
    /// Creates a pending user with no home node.
    pub async fn insert_user(&self, ctx: &AuditContext, u: &NewUser) -> Result<User, Error> {
        let mut tx = audit::begin(&self.pool, ctx).await?;
        let user = sqlx::query_as::<_, User>(
            "INSERT INTO iam.users (id, email, status)
             VALUES ($1, $2, 'pending')
             RETURNING *",
        )
        .bind(&u.id)
        .bind(&u.email)
        .fetch_one(tx.as_mut())
        .await
        .map_err(map_user_error)?;
        tx.commit().await?;
        Ok(user)
    }

    pub async fn get_user(&self, user_id: &str) -> Result<User, Error> {
        sqlx::query_as::<_, User>(
            "SELECT id, id, email, home_node_id, status, created_at
               FROM iam.users
              WHERE id = $1",
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(map_user_error)
    }

    /// Users that exist in Keycloak but have not been placed in the node tree
    /// yet, oldest first.
    pub async fn list_pending_users(&self) -> Result<Vec<User>, Error> {
        sqlx::query_as::<_, User>(
            "SELECT id, id, email, home_node_id, status, created_at
               FROM iam.users
              WHERE status = 'pending'
              ORDER BY created_at, id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_user_error)
    }

    pub async fn update_user(&self, ctx: &AuditContext, u: &UpdateUser) -> Result<User, Error> {
        let mut tx = audit::begin(&self.pool, ctx).await?;
        let user = sqlx::query_as::<_, User>(
            "UPDATE iam.users
                SET email = COALESCE($2, email)
              WHERE id = $1
              RETURNING *",
        )
        .bind(&u.id)
        .bind(&u.email)
        .fetch_one(tx.as_mut())
        .await
        .map_err(map_user_error)?;
        tx.commit().await?;
        Ok(user)
    }

    /// Places a user under a node. A pending user becomes active; an active user
    /// is moved; a disabled user keeps its disabled status.
    pub async fn assign_home_node(
        &self,
        ctx: &AuditContext,
        user_id: &str,
        node_id: &Uuid,
    ) -> Result<User, Error> {
        let mut tx = audit::begin(&self.pool, ctx).await?;
        let user = sqlx::query_as::<_, User>(
            "UPDATE iam.users
                SET home_node_id = $2,
                    status = CASE WHEN status = 'pending' THEN 'active' ELSE status END
              WHERE id = $1
              RETURNING *",
        )
        .bind(user_id)
        .bind(node_id)
        .fetch_one(tx.as_mut())
        .await
        .map_err(map_user_error)?;
        tx.commit().await?;
        Ok(user)
    }

    pub async fn deactivate_user(&self, ctx: &AuditContext, user_id: &str) -> Result<User, Error> {
        let mut tx = audit::begin(&self.pool, ctx).await?;
        let user = sqlx::query_as::<_, User>(
            "UPDATE iam.users
                SET status = 'disabled'
              WHERE id = $1
              RETURNING id, email, home_node_id, status, created_at",
        )
        .bind(user_id)
        .fetch_one(tx.as_mut())
        .await
        .map_err(map_user_error)?;
        tx.commit().await?;
        Ok(user)
    }

    /// Restores a disabled user: `active` if they have a home node, otherwise
    /// `pending`. Users in any other status are left untouched. Returns the
    /// user only when a change was made.
    pub async fn restore_user(
        &self,
        ctx: &AuditContext,
        user_id: &str,
    ) -> Result<Option<User>, Error> {
        let mut tx = audit::begin(&self.pool, ctx).await?;
        let user = sqlx::query_as::<_, User>(
            "UPDATE iam.users
                SET status = CASE WHEN home_node_id IS NOT NULL
                                  THEN 'active'::iam.user_status
                                  ELSE 'pending'::iam.user_status END
              WHERE id = $1 AND status = 'disabled'
              RETURNING id, email, home_node_id, status, created_at",
        )
        .bind(user_id)
        .fetch_optional(tx.as_mut())
        .await
        .map_err(map_user_error)?;
        tx.commit().await?;
        Ok(user)
    }
}

impl IamWriter {
    /// Users whose home node is `node_id`. `Error::NotFound` if the node doesn't exist.
    pub async fn get_node_users(&self, node_id: &Uuid) -> Result<Vec<User>, Error> {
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
        let users = sqlx::query_as::<_, User>(
            "SELECT id, email, home_node_id, status, created_at
               FROM iam.users
              WHERE home_node_id = $1
              ORDER BY email, id",
        )
        .bind(node_id)
        .fetch_all(tx.as_mut())
        .await
        .map_err(map_user_error)?;
        tx.commit().await?;
        Ok(users)
    }
}
