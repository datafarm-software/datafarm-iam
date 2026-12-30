//! Read-only client for the `iam_api_v1` contract.
//!
//! Downstream services map the results onto HTTP like so:
//! * `user_context` returns `None` → `403 unknown_subject`
//! * `UserState::Disabled` → `403 account_disabled`
//! * `UserState::Pending` → the user exists but has no home node yet: no access
//!   (`scope`, `roles_on_device` and `accessible_devices` are empty).
//! * `roles_on_device` returns `None` → no access to that device (`403`/`404`).

mod error;
mod reader;
mod types;

pub use error::Error;
pub use reader::{ChangeStream, IamReader};
pub use types::{Change, DevicePlacement, OrgRef, Role, ScopeEntry, UserContext, UserState};
