use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use chrono::{DateTime, Utc};
use resources::db::grants::{Grant, NodeGrant, NewGrant, Role, UpdateGrant};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::{
    auth::{AppState, Caller},
    error::{ApiError, ErrorBody},
};

#[derive(Serialize, Deserialize, ToSchema, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum RoleDto {
    Admin,
    Manager,
    Member,
}

impl From<RoleDto> for Role {
    fn from(r: RoleDto) -> Self {
        match r {
            RoleDto::Admin => Role::Admin,
            RoleDto::Manager => Role::Manager,
            RoleDto::Member => Role::Member,
        }
    }
}

impl From<Role> for RoleDto {
    fn from(r: Role) -> Self {
        match r {
            Role::Admin => RoleDto::Admin,
            Role::Manager => RoleDto::Manager,
            Role::Member => RoleDto::Member,
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct GrantDto {
    pub id: Uuid,
    pub user_id: String,
    pub node_id: Uuid,
    pub role: RoleDto,
    pub granted_by: Option<String>,
    pub granted_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

impl From<Grant> for GrantDto {
    fn from(g: Grant) -> Self {
        Self {
            id: g.id,
            user_id: g.user_id,
            node_id: g.node_id,
            role: g.role.into(),
            granted_by: g.granted_by,
            granted_at: g.granted_at,
            expires_at: g.expires_at,
            revoked_at: g.revoked_at,
        }
    }
}

#[derive(Deserialize, ToSchema)]
pub struct CreateGrant {
    pub user_id: String,
    pub node_id: Uuid,
    pub role: RoleDto,
    /// Omit for a grant that never expires.
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize, ToSchema)]
pub struct ChangeExpiry {
    /// New expiry; null = never expires.
    pub expires_at: Option<DateTime<Utc>>,
}

/// A grant visible at a node: held there or inherited from an ancestor.
#[derive(Serialize, ToSchema)]
pub struct NodeGrantDto {
    pub id: Uuid,
    /// The node the grant was made on (an ancestor, for inherited grants).
    pub node_id: Uuid,
    pub user_id: String,
    pub email: String,
    pub role: RoleDto,
    pub granted_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    /// True when `expires_at` has passed. Expired grants no longer confer access.
    pub expired: bool,
}

impl From<NodeGrant> for NodeGrantDto {
    fn from(g: NodeGrant) -> Self {
        Self {
            id: g.id,
            node_id: g.node_id,
            user_id: g.user_id,
            email: g.email,
            role: g.role.into(),
            granted_at: g.granted_at,
            expires_at: g.expires_at,
            expired: g.expired,
        }
    }
}

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(create_grant))
        .routes(routes!(change_expiry, revoke_grant))
        .routes(routes!(list_node_grants))
}

/// Node of a grant, authorizing the caller against it. An unknown grant is only
/// revealed (404) to a root admin; everyone else gets 403.
async fn grant_node(s: &AppState, caller: &Caller, id: &Uuid) -> Result<Uuid, ApiError> {
    match s.writer.get_grant(id).await {
        Ok(g) => Ok(g.node_id),
        Err(resources::error::Error::NotFound) => {
            s.authorize(caller, None).await?;
            Err(ApiError::NotFound)
        }
        Err(e) => Err(e.into()),
    }
}

/// Grant a user a role on a node. Requires admin on the node or an ancestor.
#[utoipa::path(
    post, path = "/v1/grants", tag = "grants", security(("bearer" = [])),
    request_body = CreateGrant,
    responses(
        (status = 201, body = GrantDto),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody),
    )
)]
async fn create_grant(
    State(s): State<AppState>,
    caller: Caller,
    Json(b): Json<CreateGrant>,
) -> Result<(StatusCode, Json<GrantDto>), ApiError> {
    let ctx = s.authorize(&caller, Some(&b.node_id)).await?;
    let grant = s
        .writer
        .grant_user_access(
            &ctx,
            &NewGrant {
                user_id: &b.user_id,
                node_id: &b.node_id,
                role: b.role.into(),
                granted_by: Some(&caller.user_id),
                expires_at: b.expires_at,
            },
        )
        .await?;
    Ok((StatusCode::CREATED, Json(grant.into())))
}

/// Change a grant's expiry. Requires admin on the grant's node or an ancestor.
#[utoipa::path(
    patch, path = "/v1/grants/{id}", tag = "grants", security(("bearer" = [])),
    params(("id" = Uuid, Path)), request_body = ChangeExpiry,
    responses(
        (status = 200, body = GrantDto),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
    )
)]
async fn change_expiry(
    State(s): State<AppState>,
    caller: Caller,
    Path(id): Path<Uuid>,
    Json(b): Json<ChangeExpiry>,
) -> Result<Json<GrantDto>, ApiError> {
    let node = grant_node(&s, &caller, &id).await?;
    let ctx = s.authorize(&caller, Some(&node)).await?;
    let grant = s
        .writer
        .update_grant(&ctx, &UpdateGrant { id: &id, expires_at: b.expires_at.as_ref() })
        .await?;
    Ok(Json(grant.into()))
}

/// Revoke a grant. Requires admin on the grant's node or an ancestor.
#[utoipa::path(
    delete, path = "/v1/grants/{id}", tag = "grants", security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    responses(
        (status = 200, body = GrantDto),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody, description = "Already revoked"),
    )
)]
async fn revoke_grant(
    State(s): State<AppState>,
    caller: Caller,
    Path(id): Path<Uuid>,
) -> Result<Json<GrantDto>, ApiError> {
    let node = grant_node(&s, &caller, &id).await?;
    let ctx = s.authorize(&caller, Some(&node)).await?;
    Ok(Json(s.writer.revoke_grant(&ctx, &id).await?.into()))
}

/// Grants at a node and inherited from its ancestors. Revoked grants are omitted;
/// expired ones are flagged. Requires admin on the node or an ancestor.
#[utoipa::path(
    get, path = "/v1/nodes/{id}/grants", tag = "grants", security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    responses(
        (status = 200, body = Vec<NodeGrantDto>),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
    )
)]
async fn list_node_grants(
    State(s): State<AppState>,
    caller: Caller,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<NodeGrantDto>>, ApiError> {
    s.authorize(&caller, Some(&id)).await?;
    let grants = s.writer.get_node_grants_inherited(&id).await?;
    Ok(Json(grants.into_iter().map(Into::into).collect()))
}
