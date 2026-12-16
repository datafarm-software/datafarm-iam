use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use chrono::{DateTime, Utc};
use resources::db::devices::{Device, DeviceRequest, MoveDevice};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

use crate::{
    auth::{AppState, Caller},
    error::{ApiError, ErrorBody},
};

#[derive(Serialize, ToSchema)]
pub struct DeviceDto {
    pub device_id: String,
    pub node_id: Uuid,
    /// Optional human-readable label.
    pub name: Option<String>,
    pub created_at: DateTime<Utc>,
}

impl From<Device> for DeviceDto {
    fn from(d: Device) -> Self {
        Self { device_id: d.device_id, node_id: d.node_id, name: d.name, created_at: d.created_at }
    }
}

#[derive(Deserialize, ToSchema)]
pub struct RegisterDevice {
    pub device_id: String,
    pub node_id: Uuid,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Deserialize, ToSchema)]
pub struct UpdateDevice {
    /// New name; null clears it.
    pub name: Option<String>,
}

#[derive(Deserialize, ToSchema)]
pub struct MoveDeviceBody {
    pub node_id: Uuid,
}

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(register_device))
        .routes(routes!(move_device))
        .routes(routes!(update_device, remove_device))
        .routes(routes!(list_node_devices))
}

/// Current node of a device, authorizing the caller against it. An unknown device
/// is only revealed (404) to a root admin; everyone else gets 403.
async fn current_node(s: &AppState, caller: &Caller, id: &str) -> Result<Uuid, ApiError> {
    match s.writer.get_device(id).await {
        Ok(d) => Ok(d.node_id),
        Err(resources::error::Error::NotFound) => {
            s.authorize(caller, None).await?;
            Err(ApiError::NotFound)
        }
        Err(e) => Err(e.into()),
    }
}

/// Register a device on a node. Requires admin on the node or an ancestor.
#[utoipa::path(
    post, path = "/v1/devices", tag = "devices", security(("bearer" = [])),
    request_body = RegisterDevice,
    responses(
        (status = 201, body = DeviceDto),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 409, body = ErrorBody, description = "Device already registered"),
    )
)]
async fn register_device(
    State(s): State<AppState>,
    caller: Caller,
    Json(b): Json<RegisterDevice>,
) -> Result<(StatusCode, Json<DeviceDto>), ApiError> {
    let ctx = s.authorize(&caller, Some(&b.node_id)).await?;
    let d = s
        .writer
        .insert_device(&ctx, &DeviceRequest { device_id: b.device_id, node_id: b.node_id, name: b.name })
        .await?;
    Ok((StatusCode::CREATED, Json(d.into())))
}

/// Move a device to another node. Requires admin over both the current and the
/// destination node.
#[utoipa::path(
    put, path = "/v1/devices/{device_id}/node", tag = "devices", security(("bearer" = [])),
    params(("device_id" = String, Path)), request_body = MoveDeviceBody,
    responses(
        (status = 200, body = DeviceDto),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
    )
)]
async fn move_device(
    State(s): State<AppState>,
    caller: Caller,
    Path(device_id): Path<String>,
    Json(b): Json<MoveDeviceBody>,
) -> Result<Json<DeviceDto>, ApiError> {
    let from = current_node(&s, &caller, &device_id).await?;
    s.authorize(&caller, Some(&from)).await?;
    let ctx = s.authorize(&caller, Some(&b.node_id)).await?;
    let d = s
        .writer
        .move_device(&ctx, &MoveDevice { device_id, node_id: b.node_id })
        .await?;
    Ok(Json(d.into()))
}

/// Remove a device. Requires admin on its current node or an ancestor.
#[utoipa::path(
    delete, path = "/v1/devices/{device_id}", tag = "devices", security(("bearer" = [])),
    params(("device_id" = String, Path)),
    responses(
        (status = 204),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
    )
)]
async fn remove_device(
    State(s): State<AppState>,
    caller: Caller,
    Path(device_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let node = current_node(&s, &caller, &device_id).await?;
    let ctx = s.authorize(&caller, Some(&node)).await?;
    s.writer.delete_device(&ctx, &device_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Set, change or clear a device's name. Requires admin on its node or an ancestor.
#[utoipa::path(
    patch, path = "/v1/devices/{device_id}", tag = "devices", security(("bearer" = [])),
    params(("device_id" = String, Path)), request_body = UpdateDevice,
    responses(
        (status = 200, body = DeviceDto),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
    )
)]
async fn update_device(
    State(s): State<AppState>,
    caller: Caller,
    Path(device_id): Path<String>,
    Json(b): Json<UpdateDevice>,
) -> Result<Json<DeviceDto>, ApiError> {
    let node = current_node(&s, &caller, &device_id).await?;
    let ctx = s.authorize(&caller, Some(&node)).await?;
    let d = s.writer.update_device_name(&ctx, &device_id, b.name.as_deref()).await?;
    Ok(Json(d.into()))
}

/// Devices placed directly at a node. Requires admin on the node or an ancestor.
#[utoipa::path(
    get, path = "/v1/nodes/{id}/devices", tag = "devices", security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    responses(
        (status = 200, body = Vec<DeviceDto>),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
    )
)]
async fn list_node_devices(
    State(s): State<AppState>,
    caller: Caller,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<DeviceDto>>, ApiError> {
    s.authorize(&caller, Some(&id)).await?;
    let devices = s.writer.get_node_devices(&id).await?;
    Ok(Json(devices.into_iter().map(Into::into).collect()))
}
