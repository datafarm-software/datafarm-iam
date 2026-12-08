use crate::db::audit::{AuditContext, Channel, Origin};
use crate::db::users::NewUser;
use crate::error::Error;
use resources_api::routes::keycloak_events::{UserEvent, UserEventKind::*};
use sqlx::{Connection, PgPool};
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

    pub fn process_user_events(&self, mut rx: mpsc::Receiver<UserEvent>) -> JoinHandle<()> {
        tokio::spawn(async move {
            while let Some(ev) = rx.recv().await {
                let user = match ev.kind {
                    Created(u) => {
                        self.insert_user(
                            &AuditContext::user(ev.admin_id, Channel::System, Origin::default()),
                            NewUser {
                                keycloak_sub: todo!(),
                                email: todo!(),
                                home_node_id: todo!(),
                            },
                        )
                        .await
                    }
                    _ => return,
                };
                if let Err(e) = apply(&self.pool, ev).await {
                    eprintln!("failed to apply event: {e}");
                }
            }
            println!("event worker drained, exiting");
        })
    }
}
