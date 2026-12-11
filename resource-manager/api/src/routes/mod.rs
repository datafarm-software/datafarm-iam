pub mod keycloak_events;
pub mod devices;
pub mod grants;
pub mod nodes;
pub mod users;

use utoipa_axum::router::OpenApiRouter;

use crate::auth::AppState;

/// The authenticated admin API (everything under `/v1`).
pub fn admin_router(state: AppState) -> OpenApiRouter {
    OpenApiRouter::new()
        .merge(nodes::router())
        .merge(devices::router())
        .merge(grants::router())
        .merge(users::router())
        .with_state(state)
}
