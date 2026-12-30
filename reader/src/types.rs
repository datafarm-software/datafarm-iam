use crate::error::Error;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UserState {
    Active,
    Pending,
    Disabled,
}

impl UserState {
    pub(crate) fn parse(s: &str) -> Result<Self, Error> {
        match s {
            "active" => Ok(Self::Active),
            "pending" => Ok(Self::Pending),
            "disabled" => Ok(Self::Disabled),
            other => Err(Error::Contract(format!("user state {other:?}"))),
        }
    }
}

/// Ordered lowest to highest: `Member < Manager < Admin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Role {
    Member,
    Manager,
    Admin,
}

impl Role {
    pub(crate) fn parse(s: &str) -> Result<Self, Error> {
        match s {
            "member" => Ok(Self::Member),
            "manager" => Ok(Self::Manager),
            "admin" => Ok(Self::Admin),
            other => Err(Error::Contract(format!("role {other:?}"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserContext {
    pub user_id: String,
    pub state: UserState,
    pub home_node_id: Option<Uuid>,
    /// Identity-provider organisation id of the home node's tenant.
    pub home_org_alias: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeEntry {
    pub grant_id: Uuid,
    pub node_id: Uuid,
    pub node_path: String,
    pub role: Role,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePlacement {
    pub device_id: String,
    pub node_id: Uuid,
    pub node_path: String,
    /// Display label only; `device_id` stays the identity.
    pub name: Option<String>,
}

/// The organization a user or device belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrgRef {
    /// Nearest node at or above that is an organization.
    pub org_node_id: Uuid,
    /// The next organization above that one (a client's vendor).
    pub parent_org_node_id: Option<Uuid>,
}

/// A change notification from `iam_v1_changes`. Ids only; re-query to learn the new state.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Change {
    /// `node`, `user`, `device` or `grant`.
    pub entity: String,
    /// `I`, `U` or `D`.
    pub op: String,
    pub id: Option<String>,
    pub user_id: Option<String>,
    pub node_id: Option<String>,
    pub device_id: Option<String>,
}
