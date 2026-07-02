use axum::{
    extract::{Request, State},
    http::header,
    middleware::Next,
    response::Response,
};
use chrono::Utc;
use sqlx::PgPool;
use uuid::Uuid;

use crate::errors::AppError;
use crate::models::AuthUser;
use crate::security::decode_token;
use crate::AppState;

/// Auth middleware: verify bearer token and attach `AuthUser`.
pub async fn auth_middleware(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Result<Response, AppError> {
    // Step 1: grab the header.
    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or(AppError::Unauthorized)?;

    let token = auth_header
        .strip_prefix("Bearer ")
        .ok_or(AppError::Unauthorized)?;

    // Step 2 & 3: decode + check token type.
    let claims = decode_token(token, &state.config.jwt_secret)?;
    if claims.token_type != "access" {
        return Err(AppError::Unauthorized);
    }

    // Step 4: the session backing this token must still be active.
    let session_exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (
            SELECT 1 FROM sessions
            WHERE id = $1 AND user_id = $2 AND expires_at > $3
        )",
    )
    .bind(claims.sid)
    .bind(claims.sub)
    .bind(Utc::now())
    .fetch_one(&state.db)
    .await?;

    if !session_exists {
        return Err(AppError::Unauthorized);
    }

    // Step 5: attach the caller's identity for handlers to use.
    req.extensions_mut().insert(AuthUser {
        user_id: claims.sub,
        session_id: claims.sid,
    });

    Ok(next.run(req).await)
}

/// Check if a user has a named permission in an organization.
pub async fn has_permission(
    pool: &PgPool,
    user_id: Uuid,
    organization_id: Uuid,
    permission_name: &str,
) -> Result<bool, AppError> {
    let allowed = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (
            SELECT 1
            FROM memberships m
            JOIN role_permissions rp ON rp.role_id = m.role_id
            JOIN permissions p ON p.id = rp.permission_id
            WHERE m.user_id = $1
              AND m.organization_id = $2
              AND p.name = $3
        )",
    )
    .bind(user_id)
    .bind(organization_id)
    .bind(permission_name)
    .fetch_one(pool)
    .await?;

    Ok(allowed)
}

/// Require a permission or return `AppError::Forbidden`.
pub async fn require_permission(
    pool: &PgPool,
    user_id: Uuid,
    organization_id: Uuid,
    permission_name: &str,
) -> Result<(), AppError> {
    if has_permission(pool, user_id, organization_id, permission_name).await? {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}
