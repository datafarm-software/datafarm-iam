use axum::{
    Json,
    extract::{Path, State},
};
use chrono::{DateTime, Utc};
use resources::db::users::{User, UserStatus};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::{
    routes::grants::GrantDto,
    auth::{AppState, Caller},
    error::{ApiError, ErrorBody},
};

#[derive(Serialize, ToSchema, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum UserStatusDto {
    Pending,
    Active,
    Disabled,
}

impl From<UserStatus> for UserStatusDto {
    fn from(s: UserStatus) -> Self {
        match s {
            UserStatus::Pending => Self::Pending,
            UserStatus::Active => Self::Active,
            UserStatus::Disabled => Self::Disabled,
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct UserDto {
    pub id: String,
    pub email: String,
    pub home_node_id: Option<Uuid>,
    pub status: UserStatusDto,
    pub created_at: DateTime<Utc>,
}

impl From<User> for UserDto {
    fn from(u: User) -> Self {
        Self {
            id: u.id,
            email: u.email,
            home_node_id: u.home_node_id,
            status: u.status.into(),
            created_at: u.created_at,
        }
    }
}

#[derive(Deserialize, ToSchema)]
pub struct AssignHomeNode {
    pub node_id: Uuid,
}

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_pending))
        .routes(routes!(get_user))
        .routes(routes!(assign_home_node))
        .routes(routes!(list_user_grants))
        .routes(routes!(list_node_users))
}

/// The user's home node, authorizing the caller against it. A user with no home node
/// (pending) can only be administered by a root admin. An unknown user is only
/// revealed (404) to a root admin; everyone else gets 403.
async fn load_user(s: &AppState, caller: &Caller, id: &str) -> Result<User, ApiError> {
    match s.writer.get_user(id).await {
        Ok(u) => Ok(u),
        Err(resources::error::Error::NotFound) => {
            s.authorize(caller, None).await?;
            Err(ApiError::NotFound)
        }
        Err(e) => Err(e.into()),
    }
}

/// List users waiting to be placed in the tree. Root admins only.
#[utoipa::path(
    get, path = "/v1/users/pending", tag = "users", security(("bearer" = [])),
    responses(
        (status = 200, body = Vec<UserDto>),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
    )
)]
async fn list_pending(
    State(s): State<AppState>,
    caller: Caller,
) -> Result<Json<Vec<UserDto>>, ApiError> {
    s.authorize(&caller, None).await?;
    let users = s.writer.list_pending_users().await?;
    Ok(Json(users.into_iter().map(Into::into).collect()))
}

/// Get a user. Requires admin on the user's home node or an ancestor (root admin
/// if the user has no home node yet). A user may always read themselves.
#[utoipa::path(
    get, path = "/v1/users/{id}", tag = "users", security(("bearer" = [])),
    params(("id" = String, Path)),
    responses(
        (status = 200, body = UserDto),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
    )
)]
async fn get_user(
    State(s): State<AppState>,
    caller: Caller,
    Path(id): Path<String>,
) -> Result<Json<UserDto>, ApiError> {
    let user = load_user(&s, &caller, &id).await?;
    if caller.user_id != id {
        s.authorize(&caller, user.home_node_id.as_ref()).await?;
    }
    Ok(Json(user.into()))
}

/// Place a user under a node (a pending user becomes active). Requires admin on the
/// target node and, if the user is already placed, on their current home node too.
#[utoipa::path(
    put, path = "/v1/users/{id}/home-node", tag = "users", security(("bearer" = [])),
    params(("id" = String, Path)), request_body = AssignHomeNode,
    responses(
        (status = 200, body = UserDto),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody),
    )
)]
async fn assign_home_node(
    State(s): State<AppState>,
    caller: Caller,
    Path(id): Path<String>,
    Json(b): Json<AssignHomeNode>,
) -> Result<Json<UserDto>, ApiError> {
    let user = load_user(&s, &caller, &id).await?;
    if let Some(current) = user.home_node_id.as_ref() {
        s.authorize(&caller, Some(current)).await?;
    }
    let ctx = s.authorize(&caller, Some(&b.node_id)).await?;
    let user = s.writer.assign_home_node(&ctx, &id, &b.node_id).await?;
    Ok(Json(user.into()))
}

/// A user's active grants (not revoked, not expired). Requires admin on the user's home
/// node or an ancestor (root admin if the user has no home node yet). A user may always
/// read their own grants.
#[utoipa::path(
    get, path = "/v1/users/{id}/grants", tag = "users", security(("bearer" = [])),
    params(("id" = String, Path)),
    responses(
        (status = 200, body = Vec<GrantDto>),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
    )
)]
async fn list_user_grants(
    State(s): State<AppState>,
    caller: Caller,
    Path(id): Path<String>,
) -> Result<Json<Vec<GrantDto>>, ApiError> {
    let user = load_user(&s, &caller, &id).await?;
    if caller.user_id != id {
        s.authorize(&caller, user.home_node_id.as_ref()).await?;
    }
    let grants = s.writer.get_user_grants(&id, true).await?;
    Ok(Json(grants.into_iter().map(Into::into).collect()))
}

/// Users whose home node is this node. Requires admin on the node or an ancestor.
#[utoipa::path(
    get, path = "/v1/nodes/{id}/users", tag = "users", security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    responses(
        (status = 200, body = Vec<UserDto>),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
    )
)]
async fn list_node_users(
    State(s): State<AppState>,
    caller: Caller,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<UserDto>>, ApiError> {
    s.authorize(&caller, Some(&id)).await?;
    let users = s.writer.get_node_users(&id).await?;
    Ok(Json(users.into_iter().map(Into::into).collect()))
}
