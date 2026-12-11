pub mod keycloak_events;
pub mod devices;
pub mod nodes;

use utoipa_axum::router::OpenApiRouter;

use crate::auth::AppState;

/// The authenticated admin API (everything under `/v1`).
pub fn admin_router(state: AppState) -> OpenApiRouter {
    OpenApiRouter::new()
        .merge(nodes::router())
        .merge(devices::router())
        .with_state(state)
}
