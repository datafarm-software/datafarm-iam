use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use chrono::{DateTime, Utc};
use resources::db::nodes::{NewNode, Node, UpdateNode};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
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

/// One node of a subtree listing.
#[derive(Serialize, ToSchema)]
pub struct TreeNodeDto {
    pub id: Uuid,
    pub parent_id: Option<Uuid>,
    pub name: String,
    pub keycloak_org_id: Option<String>,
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

#[derive(Deserialize, IntoParams)]
pub struct FindNodeQuery {
    /// The Keycloak organization id the node is the tenant boundary for.
    pub keycloak_org_id: String,
}

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(create_node, find_node_by_org))
        .routes(routes!(get_node, rename_node, delete_node))
        .routes(routes!(get_node_tree))
}

/// Get a node by id. Requires admin on the node or an ancestor.
#[utoipa::path(
    get, path = "/v1/nodes/{id}", tag = "nodes", security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    responses(
        (status = 200, body = NodeDto),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
    )
)]
async fn get_node(
    State(s): State<AppState>,
    caller: Caller,
    Path(id): Path<Uuid>,
) -> Result<Json<NodeDto>, ApiError> {
    s.authorize(&caller, Some(&id)).await?;
    Ok(Json(s.writer.get_node(&id).await?.into()))
}

/// Find the node for a Keycloak organization, i.e. the organization's root node.
/// Requires admin on that node or an ancestor. An unknown organization is only
/// revealed (404) to a root admin; everyone else gets 403.
#[utoipa::path(
    get, path = "/v1/nodes", tag = "nodes", security(("bearer" = [])),
    params(FindNodeQuery),
    responses(
        (status = 200, body = NodeDto),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
    )
)]
async fn find_node_by_org(
    State(s): State<AppState>,
    caller: Caller,
    Query(q): Query<FindNodeQuery>,
) -> Result<Json<NodeDto>, ApiError> {
    match s.writer.get_node_by_org_id(&q.keycloak_org_id).await {
        Ok(node) => {
            s.authorize(&caller, Some(&node.id)).await?;
            Ok(Json(node.into()))
        }
        Err(resources::error::Error::NotFound) => {
            s.authorize(&caller, None).await?;
            Err(ApiError::NotFound)
        }
        Err(e) => Err(e.into()),
    }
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

/// The node and all its descendants as a flat list, parents before children.
/// Requires admin on the node or an ancestor.
#[utoipa::path(
    get, path = "/v1/nodes/{id}/tree", tag = "nodes", security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    responses(
        (status = 200, body = Vec<TreeNodeDto>),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
    )
)]
async fn get_node_tree(
    State(s): State<AppState>,
    caller: Caller,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<TreeNodeDto>>, ApiError> {
    s.authorize(&caller, Some(&id)).await?;
    let nodes = s.writer.get_node_subtree(&id).await?;
    Ok(Json(
        nodes
            .into_iter()
            .map(|n| TreeNodeDto {
                id: n.id,
                parent_id: n.parent_id,
                name: n.name,
                keycloak_org_id: n.keycloak_org_id,
            })
            .collect(),
    ))
}
