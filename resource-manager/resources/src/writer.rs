use crate::db::audit::{AuditContext, Channel, Origin};
use crate::db::users::NewUser;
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

    pub fn process_user_events(
        self: Arc<Self>,
        mut rx: mpsc::Receiver<UserEvent>,
    ) -> JoinHandle<()> {
        let worker = Arc::clone(&self);
        tokio::spawn(async move {
            while let Some(ev) = rx.recv().await {
                let _user = match ev.kind {
                    Created(u) => {
                        worker
                            .insert_user(
                                &AuditContext::user(
                                    ev.admin_id,
                                    Channel::System,
                                    Origin::default(),
                                ),
                                &NewUser {
                                    id: u.user_id,
                                    email: u.email.unwrap_or_default(),
                                },
                            )
                            .await
                    }
                    _ => return,
                };
            }
            println!("event worker drained, exiting");
        })
    }
}
