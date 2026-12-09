use crate::db::audit::{AuditContext, Channel, Origin};
use crate::db::users::{NewUser, UpdateUser};
use crate::error::Error;
use resources_api::routes::keycloak_events::{UserEvent, UserEventKind::*};
use sqlx::{Connection, PgPool};
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

pub struct IamWriter {
    pub pool: PgPool,
}

impl IamWriter {
    pub async fn new(pool: PgPool) -> Result<Self, Error> {
        let mut conn = pool.acquire().await?;
        conn.ping().await?;
        Ok(Self { pool })
    }

    /// Background worker: applies Keycloak events until every sender is dropped.
    /// A failing event is logged and skipped; it never stops the worker.
    pub fn process_user_events(
        self: Arc<Self>,
        mut rx: mpsc::Receiver<UserEvent>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            while let Some(ev) = rx.recv().await {
                let event_id = ev.event_id;
                if let Err(e) = self.keycloak_event_respond(ev).await {
                    eprintln!("keycloak event {event_id} failed: {e:?}");
                }
            }
            println!("event worker drained, exiting");
        })
    }

    /// Applies a single Keycloak user event to the IAM database.
    ///
    /// * `Created`  inserts a pending user (placement happens later via `assign_home_node`).
    /// * `Updated`  syncs the email; a snapshot with `enabled == false` also disables the
    ///   user. `enabled == true` never reactivates: activation is only done by assigning
    ///   a home node.
    /// * `Deleted`  soft-deletes by disabling the user (the table has no DELETE grant and
    ///   grants reference it); the home node is kept.
    ///
    /// Failures (unknown user, duplicate id, ...) are returned to the caller unchanged.
    pub async fn keycloak_event_respond(&self, ev: UserEvent) -> Result<(), Error> {
        let ctx = AuditContext::user(ev.admin_id, Channel::System, Origin::default());
        match ev.kind {
            Created(u) => {
                self.insert_user(
                    &ctx,
                    &NewUser {
                        id: u.user_id,
                        email: u.email.unwrap_or_default(),
                    },
                )
                .await?;
            }
            Updated(u) => {
                self.update_user(
                    &ctx,
                    &UpdateUser {
                        id: u.user_id.clone(),
                        email: u.email,
                    },
                )
                .await?;
                if !u.enabled {
                    self.deactivate_user(&ctx, &u.user_id).await?;
                }
            }
            Deleted => {
                self.deactivate_user(&ctx, &ev.user_id.to_string()).await?;
            }
        }
        Ok(())
    }
}
