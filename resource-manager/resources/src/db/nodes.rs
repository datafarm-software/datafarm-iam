use crate::db::{audit, audit::AuditContext};
use crate::error::Error;
use crate::writer::IamWriter;
use chrono::{DateTime, Utc};
use uuid::Uuid;

/// Input for creating a node. id, path and created_at are filled in by the database
/// (gen_random_uuid(), the nodes_set_path trigger, now()), so they aren't here.
/// Reparenting an existing node goes through iam.move_node(), not an update of parent_id.
#[derive(Debug, Clone)]
pub struct NewNode {
    /// None = a root node.
    pub parent_id: Option<Uuid>,
    pub name: String,
    /// Some(..) marks this node as a tenant (org) boundary.
    pub keycloak_org_id: Option<String>,
}

/// A full row of iam.nodes, as returned by `INSERT ... RETURNING` or a SELECT.
///
/// `path` is an ltree in Postgres, which sqlx can't decode, so every query that returns
/// it must cast: `path::text AS path`. Example column list:
///   id, parent_id, path::text AS path, name, keycloak_org_id, created_at
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Node {
    pub id: Uuid,
    pub parent_id: Option<Uuid>,
    pub path: String,
    pub name: String,
    pub keycloak_org_id: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct UpdateNode<'a> {
    pub id: &'a Uuid,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct MoveNode<'a> {
    pub id: &'a Uuid,
    pub parent_id: &'a Uuid,
}

impl IamWriter {
    pub async fn insert_node(&self, ctx: &AuditContext, n: &NewNode) -> Result<Node, Error> {
        let mut tx = audit::begin(&self.pool, ctx).await?;
        let node = sqlx::query_as::<_, Node>(
            "INSERT INTO iam.nodes (parent_id, name, keycloak_org_id)\
                VALUES ($1, $2, $3)
                RETURNING *, path::text AS path",
        )
        .bind(n.parent_id)
        .bind(&n.name)
        .bind(&n.keycloak_org_id)
        .fetch_one(tx.as_mut())
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(db) if db.is_unique_violation() => {
                Error::Conflict("a node with this keycloak org id already exists")
            }
            sqlx::Error::Database(db) if db.is_check_violation() => Error::NodeLimit,
            sqlx::Error::Database(db) if db.is_foreign_key_violation() => {
                Error::Conflict("foreign key violation")
            }
            sqlx::Error::Database(db) if db.code().as_deref() == Some("P0001") => {
                if db.message().contains("not found") {
                    Error::NotFound
                } else {
                    Error::Database(sqlx::Error::Database(db))
                }
            }
            other => Error::Database(other),
        })?;
        tx.commit().await?;
        Ok(node)
    }

    pub async fn update_node(&self, ctx: &AuditContext, n: &UpdateNode<'_>) -> Result<Node, Error> {
        let mut tx = audit::begin(&self.pool, ctx).await?;
        let node = sqlx::query_as::<_, Node>(
            "UPDATE iam.nodes
            SET name = COALESCE($2, name)
            WHERE id = $1
            RETURNING *, path::text AS path",
        )
        .bind(n.id)
        .bind(&n.name)
        .fetch_one(tx.as_mut())
        .await
        .map_err(|e| match e {
            sqlx::Error::RowNotFound => Error::NotFound,
            other => Error::Database(other),
        })?;
        tx.commit().await?;
        Ok(node)
    }

    pub async fn move_node(&self, ctx: &AuditContext, n: &MoveNode<'_>) -> Result<Node, Error> {
        let mut tx = audit::begin(&self.pool, ctx).await?;
        let _res = sqlx::query("SELECT iam.move_node($1, $2)")
            .bind(n.id)
            .bind(n.parent_id)
            .fetch_one(tx.as_mut())
            .await
            .map_err(|e| match e {
                sqlx::Error::Database(db) if db.code().as_deref() == Some("P0001") => {
                    if db.message().contains("own subtree") {
                        Error::Conflict("can not move a node into its own subtree")
                    } else if db.message().contains("parent not found") {
                        Error::NotFound
                    } else {
                        Error::Database(sqlx::Error::Database(db))
                    }
                }
                other => Error::Database(other),
            })?;
        let node =
            sqlx::query_as::<_, Node>("SELECT *, path::text AS path FROM iam.nodes WHERE id=$1")
                .bind(n.id)
                .fetch_one(tx.as_mut())
                .await?;
        tx.commit().await?;
        Ok(node)
    }

    pub async fn get_node(&self, node_id: &Uuid) -> Result<Node, Error> {
        let node = sqlx::query_as::<_, Node>(
            "SELECT id, parent_id, path::text as path, name, keycloak_org_id, created_at
            FROM iam.nodes WHERE id = $1",
        )
        .bind(node_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| match e {
            sqlx::Error::RowNotFound => Error::NotFound,
            other => Error::Database(other),
        })?;
        Ok(node)
    }

    /// The node that is the tenant boundary for a Keycloak organization.
    /// `keycloak_org_id` is unique, so there is at most one.
    pub async fn get_node_by_org_id(&self, keycloak_org_id: &str) -> Result<Node, Error> {
        sqlx::query_as::<_, Node>(
            "SELECT id, parent_id, path::text as path, name, keycloak_org_id, created_at
            FROM iam.nodes WHERE keycloak_org_id = $1",
        )
        .bind(keycloak_org_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| match e {
            sqlx::Error::RowNotFound => Error::NotFound,
            other => Error::Database(other),
        })
    }

    pub async fn delete_node(&self, ctx: &AuditContext, node_id: &Uuid) -> Result<Node, Error> {
        let mut tx = audit::begin(&self.pool, ctx).await?;
        let node = sqlx::query_as::<_, Node>(
            "DELETE FROM iam.nodes WHERE id = $1 RETURNING *, path::text as path",
        )
        .bind(node_id)
        .fetch_one(tx.as_mut())
        .await
        .map_err(|e| match e {
            sqlx::Error::RowNotFound => Error::NotFound,
            sqlx::Error::Database(db) if db.is_foreign_key_violation() => {
                Error::Conflict("foreign key violation")
            }
            other => Error::Database(other),
        })?;
        tx.commit().await?;
        Ok(node)
    }
}

impl IamWriter {
    /// The node and all its descendants, parents before children.
    /// Returns `Error::NotFound` when the node doesn't exist.
    pub async fn get_node_subtree(&self, node_id: &Uuid) -> Result<Vec<Node>, Error> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(tx.as_mut())
            .await?;
        let nodes = sqlx::query_as::<_, Node>(
            "SELECT n.id, n.parent_id, n.path::text AS path, n.name, n.keycloak_org_id, n.created_at
               FROM iam.nodes n
               JOIN iam.nodes root ON root.id = $1
              WHERE n.path <@ root.path
              ORDER BY nlevel(n.path), n.name, n.id",
        )
        .bind(node_id)
        .fetch_all(tx.as_mut())
        .await?;
        tx.commit().await?;
        if nodes.is_empty() {
            return Err(Error::NotFound);
        }
        Ok(nodes)
    }
}
