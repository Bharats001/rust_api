pub mod config;
pub mod errors;
pub mod handlers;
pub mod middleware;
pub mod models;
pub mod security;

use axum::{
    middleware::from_fn_with_state,
    routing::{delete, get, patch, post},
    Router,
};

use config::Config;

/// Shared application state handed to every handler via Axum's
/// `State` extractor. Cheap to clone: the pool is an Arc internally
/// and the config is small.
#[derive(Clone)]
pub struct AppState {
    pub db: sqlx::PgPool,
    pub config: Config,
}

/// Builds the full route tree. Kept in the library so both `main.rs`
/// and the integration tests build the exact same app.
pub fn build_router(state: AppState) -> Router {
    // Routes that require a valid access token.
    let protected_routes = Router::new()
        .route("/auth/logout", post(handlers::auth::logout))
        .route("/auth/me", get(handlers::auth::me))
        .route("/organizations", post(handlers::orgs::create_org))
        .route("/organizations", get(handlers::orgs::list_orgs))
        .route(
            "/organizations/:org_id/members",
            post(handlers::orgs::add_member),
        )
        .route(
            "/organizations/:org_id/members",
            get(handlers::orgs::list_members),
        )
        .route(
            "/organizations/:org_id/members/role",
            patch(handlers::roles::assign_role_to_member),
        )
        .route(
            "/organizations/:org_id/roles",
            post(handlers::roles::create_role),
        )
        .route(
            "/organizations/:org_id/roles",
            get(handlers::roles::list_roles),
        )
        .route(
            "/organizations/:org_id/roles/:role_id/permissions",
            post(handlers::roles::assign_permission_to_role),
        )
        .route("/permissions", get(handlers::roles::list_permissions))
        .route(
            "/organizations/:org_id/api-keys",
            post(handlers::apikeys::create_api_key),
        )
        .route(
            "/organizations/:org_id/api-keys",
            get(handlers::apikeys::list_api_keys),
        )
        .route(
            "/organizations/:org_id/api-keys/:key_id",
            delete(handlers::apikeys::revoke_api_key),
        )
        .route("/sessions", get(handlers::sessions::list_sessions))
        .route(
            "/sessions/:session_id",
            delete(handlers::sessions::revoke_session),
        )
        .layer(from_fn_with_state(state.clone(), middleware::auth_middleware));

    // Routes that anyone can call without a token.
    let public_routes = Router::new()
        .route("/health", get(health))
        .route("/auth/register", post(handlers::auth::register))
        .route("/auth/login", post(handlers::auth::login))
        .route("/auth/refresh", post(handlers::auth::refresh));

    Router::new()
        .merge(public_routes)
        .merge(protected_routes)
        .with_state(state)
}

async fn health() -> &'static str {
    "ok"
}
