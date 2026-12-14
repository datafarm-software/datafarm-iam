pub mod keycloak_events;
pub mod devices;
pub mod grants;
pub mod nodes;
pub mod users;

use utoipa::{
    Modify, OpenApi,
    openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme},
};
use utoipa_axum::router::OpenApiRouter;

use crate::auth::AppState;

/// Registers the `bearer` security scheme the route annotations refer to.
struct BearerAuth;

impl Modify for BearerAuth {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        openapi.components.get_or_insert_default().add_security_scheme(
            "bearer",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("JWT")
                    .build(),
            ),
        );
    }
}

#[derive(OpenApi)]
#[openapi(
    info(title = "DataFarm IAM admin API", version = "1.0.0"),
    modifiers(&BearerAuth)
)]
struct ApiDoc;

/// The admin API's routes and OpenAPI document, not yet bound to any state.
fn api_router() -> OpenApiRouter<AppState> {
    OpenApiRouter::with_openapi(ApiDoc::openapi())
        .merge(nodes::router())
        .merge(devices::router())
        .merge(grants::router())
        .merge(users::router())
}

/// The authenticated admin API (everything under `/v1`).
pub fn admin_router(state: AppState) -> OpenApiRouter {
    api_router().with_state(state)
}

/// The admin API's OpenAPI document. Needs no database, config or running server.
pub fn openapi() -> utoipa::openapi::OpenApi {
    api_router().split_for_parts().1
}
