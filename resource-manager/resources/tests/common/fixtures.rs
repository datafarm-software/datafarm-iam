//! Shared test constants. Every value here mirrors a row in `fixtures/*.sql`.
//! If you change a fixture, change it here too (and vice versa).
//!
//! Fixture load order: nodes -> users -> grants -> devices -> node_deletions
//!   #[sqlx::test(fixtures("nodes", "users", "grants", "devices"))]
//!
//! `node_deletions` is only needed by the delete tests, and depends on the four
//! base fixtures before it:
//!   #[sqlx::test(fixtures("nodes", "users", "grants", "devices", "node_deletions"))]

#![allow(dead_code)]

use uuid::{Uuid, uuid};

/// Tree: DataFarm -> CompanyA -> ClientA
///                            |
///                            -> ClientB
///                               |
///                               -> the delete scenarios (see below)
pub mod node {
    use super::*;

    pub const DATAFARM: Uuid = uuid!("00000000-0000-0000-0000-000000000001");
    pub const COMPANY_A: Uuid = uuid!("00000000-0000-0000-0000-000000000002");
    pub const CLIENT_A: Uuid = uuid!("00000000-0000-0000-0000-000000000003");
    pub const CLIENT_B: Uuid = uuid!("00000000-0000-0000-0000-000000000004");

    pub const DATAFARM_NAME: &str = "DataFarm";
    pub const COMPANY_A_NAME: &str = "CompanyA";
    pub const CLIENT_A_NAME: &str = "ClientA";
    pub const CLIENT_B_NAME: &str = "ClientB";

    /// Tenant (org) boundaries. DataFarm has none.
    pub const COMPANY_A_ORG: &str = "seed-org-companya";
    pub const CLIENT_A_ORG: &str = "seed-org-clienta";
    pub const CLIENT_B_ORG: &str = "seed-org-clientb";

    // -----------------------------------------------------------------
    // Delete scenarios (fixture: node_deletions), all children of CLIENT_B.
    // Each node is blocked from deletion by exactly one thing.
    //
    //   CLIENT_B
    //   |- DEL_BLOCKED_BY_CHILD   has the child DEL_CHILD
    //   |    `- DEL_CHILD         empty, deletable once its parent is out of the way
    //   |- DEL_BLOCKED_BY_DEVICE  holds device::DEV_DEL_1
    //   |- DEL_BLOCKED_BY_GRANT   holds a grant: user::BOB, role::MEMBER, granted by DF_USER
    //   |- DEL_BLOCKED_BY_USER    user::DEL_HOMED is homed here
    //   `- DEL_EMPTY              control: nothing attached, deletes cleanly
    // -----------------------------------------------------------------

    pub const DEL_BLOCKED_BY_CHILD: Uuid = uuid!("00000000-0000-0000-0000-000000000011");
    pub const DEL_CHILD: Uuid = uuid!("00000000-0000-0000-0000-000000000012");
    pub const DEL_BLOCKED_BY_DEVICE: Uuid = uuid!("00000000-0000-0000-0000-000000000013");
    pub const DEL_BLOCKED_BY_GRANT: Uuid = uuid!("00000000-0000-0000-0000-000000000014");
    pub const DEL_BLOCKED_BY_USER: Uuid = uuid!("00000000-0000-0000-0000-000000000015");
    pub const DEL_EMPTY: Uuid = uuid!("00000000-0000-0000-0000-000000000016");

    pub const DEL_BLOCKED_BY_CHILD_NAME: &str = "DelBlockedByChild";
    pub const DEL_CHILD_NAME: &str = "DelChild";
    pub const DEL_BLOCKED_BY_DEVICE_NAME: &str = "DelBlockedByDevice";
    pub const DEL_BLOCKED_BY_GRANT_NAME: &str = "DelBlockedByGrant";
    pub const DEL_BLOCKED_BY_USER_NAME: &str = "DelBlockedByUser";
    pub const DEL_EMPTY_NAME: &str = "DelEmpty";
}

/// User ids are Keycloak user ids (the token `sub`): opaque text, never parsed.
/// BOB uses the composite `f:` form Keycloak gives federated (LDAP) users, so
/// nothing under test can assume a UUID.
pub mod user {
    use super::*;

    pub const DF_USER: &str = "seed-user-df";
    pub const BOB: &str = "f:seed-ldap:bob";
    pub const TOM: &str = "seed-user-tom";
    /// Only present with the node_deletions fixture.
    pub const DEL_HOMED: &str = "seed-user-del-homed";
    /// Active, homed at DataFarm, holds no grants.
    pub const UNASSIGNED_USER: &str = "seed-user-unassigned";
    /// Pending: exists in Keycloak but has no home node yet.
    pub const PENDING_USER: &str = "seed-user-pending";

    pub const DF_USER_EMAIL: &str = "df@datafarm.co.za";
    pub const BOB_EMAIL: &str = "bob@companya.com";
    pub const TOM_EMAIL: &str = "tom@clienta.com";
    pub const DEL_HOMED_EMAIL: &str = "homed@clientb.com";
    pub const UNASSIGNED_USER_EMAIL: &str = "user@unassigned.com";
    pub const PENDING_USER_EMAIL: &str = "pending@datafarm.co.za";

    // Home nodes (the pending user has none)
    pub const DF_USER_HOME: Uuid = node::DATAFARM;
    pub const BOB_HOME: Uuid = node::COMPANY_A;
    pub const TOM_HOME: Uuid = node::CLIENT_A;
    pub const DEL_HOMED_HOME: Uuid = node::DEL_BLOCKED_BY_USER;
    pub const UNASSIGN_USER_HOME: Uuid = node::DATAFARM;
}

pub mod device {
    pub const DEV_1001: &str = "dev-1001"; // placed on ClientA
    /// Only present with the node_deletions fixture.
    pub const DEV_DEL_1: &str = "dev-del-1"; // placed on DEL_BLOCKED_BY_DEVICE
}

pub mod role {
    pub const ADMIN: &str = "admin";
    pub const MANAGER: &str = "manager";
    pub const MEMBER: &str = "member";
}

// ---------------------------------------------------------------------
// ltree helpers. Paths are built from ids with '-' replaced by '_', as in
// iam.nodes_set_path(), so these let tests assert on `nodes.path` and on
// the `node_path` values returned by the iam_api_v1 contract.
// ---------------------------------------------------------------------

/// One ltree label for a node id.
pub fn ltree_label(id: Uuid) -> String {
    id.to_string().replace('-', "_")
}

/// Dotted ltree path for a chain of ids, root first.
pub fn ltree_path(chain: &[Uuid]) -> String {
    chain
        .iter()
        .map(|id| ltree_label(*id))
        .collect::<Vec<_>>()
        .join(".")
}

pub fn datafarm_path() -> String {
    ltree_path(&[node::DATAFARM])
}

pub fn company_a_path() -> String {
    ltree_path(&[node::DATAFARM, node::COMPANY_A])
}

pub fn client_a_path() -> String {
    ltree_path(&[node::DATAFARM, node::COMPANY_A, node::CLIENT_A])
}
