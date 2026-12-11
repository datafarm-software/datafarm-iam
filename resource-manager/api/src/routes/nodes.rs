use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use chrono::{DateTime, Utc};
use resources::db::nodes::{NewNode, Node, UpdateNode};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::{
    auth::{AppState, Caller},
    error::{ApiError, ErrorBody},
};

#[derive(Serialize, ToSchema)]
pub struct NodeDto {
    pub id: Uuid,
    pub parent_id: Option<Uuid>,
    /// Materialised ltree path of the node.
    pub path: String,
    pub name: String,
    /// Set when the node is a tenant (org) boundary.
    pub keycloak_org_id: Option<String>,
    pub created_at: DateTime<Utc>,
}

impl From<Node> for NodeDto {
    fn from(n: Node) -> Self {
        Self {
            id: n.id,
            parent_id: n.parent_id,
            path: n.path,
            name: n.name,
            keycloak_org_id: n.keycloak_org_id,
            created_at: n.created_at,
        }
    }
}

#[derive(Deserialize, ToSchema)]
pub struct CreateNode {
    /// Required: hierarchies only grow downward, so roots are not created through the API.
    pub parent_id: Uuid,
    pub name: String,
    pub keycloak_org_id: Option<String>,
}

#[derive(Deserialize, ToSchema)]
pub struct RenameNode {
    pub name: String,
}

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(create_node))
        .routes(routes!(rename_node, delete_node))
}

/// Create a node under `parent_id`. Requires admin on the parent or an ancestor.
#[utoipa::path(
    post, path = "/v1/nodes", tag = "nodes", security(("bearer" = [])),
    request_body = CreateNode,
    responses(
        (status = 201, body = NodeDto),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 422, body = ErrorBody, description = "Depth limit reached"),
    )
)]
async fn create_node(
    State(s): State<AppState>,
    caller: Caller,
    Json(b): Json<CreateNode>,
) -> Result<(StatusCode, Json<NodeDto>), ApiError> {
    let ctx = s.authorize(&caller, Some(&b.parent_id)).await?;
    let node = s
        .writer
        .insert_node(
            &ctx,
            &NewNode {
                parent_id: Some(b.parent_id),
                name: b.name,
                keycloak_org_id: b.keycloak_org_id,
            },
        )
        .await?;
    Ok((StatusCode::CREATED, Json(node.into())))
}

/// Rename a node. Requires admin on the node or an ancestor.
#[utoipa::path(
    patch, path = "/v1/nodes/{id}", tag = "nodes", security(("bearer" = [])),
    params(("id" = Uuid, Path)), request_body = RenameNode,
    responses(
        (status = 200, body = NodeDto),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
    )
)]
async fn rename_node(
    State(s): State<AppState>,
    caller: Caller,
    Path(id): Path<Uuid>,
    Json(b): Json<RenameNode>,
) -> Result<Json<NodeDto>, ApiError> {
    let ctx = s.authorize(&caller, Some(&id)).await?;
    let node = s
        .writer
        .update_node(&ctx, &UpdateNode { id: &id, name: b.name })
        .await?;
    Ok(Json(node.into()))
}

/// Delete an empty node (no children, devices, grants or homed users).
/// Requires admin on the node or an ancestor.
#[utoipa::path(
    delete, path = "/v1/nodes/{id}", tag = "nodes", security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    responses(
        (status = 204),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody, description = "Node is not empty"),
    )
)]
async fn delete_node(
    State(s): State<AppState>,
    caller: Caller,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let ctx = s.authorize(&caller, Some(&id)).await?;
    s.writer.delete_node(&ctx, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}
