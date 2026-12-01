//! Audit context for the IAM writer.
//!
//! The database captures every change (see migration 4). This module only hands it the
//! story: who acted, on whose behalf, under what authority, why, and from where.
//!
//! Two sources feed the context:
//!   * `AuditContext`: explicit, built by the service/policy layer per operation.
//!   * `Origin`: ambient request data (trace id, request id, ip, user agent), placed in a
//!     task-local by the HTTP middleware so no method signature has to carry it.

use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Actor {
    User(Uuid),
    /// Bootstrap, fixtures, ops tooling. Stored as `actor_id = NULL`.
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    Ui,
    Api,
    System,
}

impl Channel {
    fn as_str(self) -> &'static str {
        match self {
            Channel::Ui => "ui",
            Channel::Api => "api",
            Channel::System => "system",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuditContext {
    pub origin: Origin,
    pub session_id: Option<String>,
    pub reason: Option<String>,
    /// Overrides the trigger's derived label (`grant.revoke`, `node.move`, ...).
    /// Applies to EVERY row written in the transaction, so only set it when the
    /// transaction touches a single kind of row.
    pub action: Option<String>,
    pub actor: Actor,
    /// Support staff acting inside a tenant: the tenant user being acted for.
    pub on_behalf_of: Option<Uuid>,
    /// The grant that permitted this action, as resolved by the policy layer.
    pub authorized_via: Option<Uuid>,
    pub channel: Channel,
}

impl AuditContext {
    pub fn user(id: Uuid, channel: Channel, origin: Origin) -> Self {
        Self {
            actor: Actor::User(id),
            channel,
            origin,
            on_behalf_of: None,
            authorized_via: None,
            session_id: None,
            reason: None,
            action: None,
        }
    }

    pub fn system() -> Self {
        Self {
            actor: Actor::System,
            channel: Channel::System,
            origin: Origin::default(),
            on_behalf_of: None,
            authorized_via: None,
            session_id: None,
            reason: None,
            action: None,
        }
    }

    pub fn on_behalf_of(mut self, user_id: Uuid) -> Self {
        self.on_behalf_of = Some(user_id);
        self
    }

    pub fn authorized_via(mut self, grant_id: Uuid) -> Self {
        self.authorized_via = Some(grant_id);
        self
    }

    pub fn session(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = Some(session_id.into());
        self
    }

    pub fn reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    pub fn action(mut self, action: impl Into<String>) -> Self {
        self.action = Some(action.into());
        self
    }
}

/// Ambient request data. Populated by the HTTP middleware; empty outside a request
/// (tests, background jobs), which is fine: every column it feeds is optional.
#[derive(Debug, Clone, Default)]
pub struct Origin {
    pub trace_id: Option<String>,
    pub request_id: Option<String>,
    pub source_ip: Option<String>,
    pub user_agent: Option<String>,
}

tokio::task_local! {
    pub static ORIGIN: Origin;
}

// One static statement, so sqlx prepares and caches it once per connection.
const SET_CONTEXT: &str =
    "SELECT iam.audit_set_context($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)";

/// Begin a transaction with the audit context already set.
///
/// Every writer method that modifies data must start its transaction here. The context is
/// local to the transaction, so it disappears on commit or rollback and cannot leak
/// across pooled connections. Writing without it fails in the database.
pub(crate) async fn begin(
    pool: &PgPool,
    ctx: &AuditContext,
) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    // `try_with` fails outside a request scope; default to an empty Origin.
    let origin = ORIGIN.try_with(Clone::clone).unwrap_or_default();

    let actor = match ctx.actor {
        Actor::User(id) => id.to_string(),
        Actor::System => "system".to_owned(),
    };

    let mut tx = pool.begin().await?;
    sqlx::query(SET_CONTEXT)
        .bind(actor)
        .bind(ctx.on_behalf_of.map(|u| u.to_string()))
        .bind(ctx.authorized_via.map(|u| u.to_string()))
        .bind(ctx.action.clone())
        .bind(ctx.reason.clone())
        .bind(origin.trace_id)
        .bind(origin.request_id)
        .bind(ctx.session_id.clone())
        .bind(origin.source_ip)
        .bind(origin.user_agent)
        .bind(ctx.channel.as_str())
        .execute(tx.as_mut())
        .await?;
    Ok(tx)
}
