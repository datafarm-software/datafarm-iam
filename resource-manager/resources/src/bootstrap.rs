//! First-run provisioning: the root node, the `datafarm-admin` service user and its
//! root `admin` grant. Safe to run repeatedly.

use crate::db::audit::AuditContext;
use crate::db::grants::{NewGrant, Role};
use crate::db::nodes::NewNode;
use crate::db::users::{NewUser, UserStatus};
use crate::error::Error;
use crate::writer::IamWriter;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct BootstrapInput {
    /// Name of the root node (DataFarm).
    pub root_name: String,
    /// Keycloak `sub` of the `datafarm-admin` account.
    pub admin_sub: String,
    pub admin_email: String,
}

#[derive(Debug, Clone)]
pub struct BootstrapOutcome {
    pub root_id: Uuid,
    pub created_root: bool,
    pub created_user: bool,
    pub created_grant: bool,
}

impl IamWriter {
    /// Ensures the root node, an active admin user homed at it, and an active root
    /// `admin` grant exist. Everything is recorded in the audit log as `system`.
    pub async fn bootstrap(&self, input: &BootstrapInput) -> Result<BootstrapOutcome, Error> {
        let ctx = AuditContext::system().action("bootstrap");

        let existing: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM iam.nodes WHERE parent_id IS NULL AND name = $1")
                .bind(&input.root_name)
                .fetch_optional(&self.pool)
                .await?;
        let (root_id, created_root) = match existing {
            Some(id) => (id, false),
            None => {
                let n = self
                    .insert_node(
                        &ctx,
                        &NewNode {
                            parent_id: None,
                            name: input.root_name.clone(),
                            keycloak_org_id: None,
                        },
                    )
                    .await?;
                (n.id, true)
            }
        };

        let mut created_user = false;
        let user = match self.get_user(&input.admin_sub).await {
            Ok(u) => u,
            Err(Error::NotFound) => {
                created_user = true;
                self.insert_user(
                    &ctx,
                    &NewUser {
                        id: input.admin_sub.clone(),
                        email: input.admin_email.clone(),
                    },
                )
                .await?
            }
            Err(e) => return Err(e),
        };
        if user.home_node_id != Some(root_id) || user.status != UserStatus::Active {
            self.assign_home_node(&ctx, &user.id, &root_id).await?;
            if user.status == UserStatus::Disabled {
                self.restore_user(&ctx, &user.id).await?;
            }
        }

        let has_grant: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM iam.grants
              WHERE user_id = $1 AND node_id = $2 AND role = 'admin' AND revoked_at IS NULL)",
        )
        .bind(&input.admin_sub)
        .bind(root_id)
        .fetch_one(&self.pool)
        .await?;
        if !has_grant {
            self.grant_user_access(
                &ctx,
                &NewGrant {
                    user_id: &input.admin_sub,
                    node_id: &root_id,
                    role: Role::Admin,
                    granted_by: None,
                    expires_at: None,
                },
            )
            .await?;
        }

        Ok(BootstrapOutcome {
            root_id,
            created_root,
            created_user,
            created_grant: !has_grant,
        })
    }
}
