use axum::{
    extract::{Path, State},
    Extension, Json,
};
use serde::Deserialize;
use uuid::Uuid;

use crate::errors::AppError;
use crate::middleware::require_permission;
use crate::models::{Permission, Role};
use crate::models::AuthUser;
use crate::AppState;

// DTOs

#[derive(Debug, Deserialize)]
pub struct CreateRoleRequest {
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct AssignPermissionRequest {
    pub permission_name: String,
}

#[derive(Debug, Deserialize)]
pub struct AssignRoleRequest {
    pub user_id: Uuid,
    pub role_id: Uuid,
}

// Handlers

/// List global permissions (GET /permissions)
pub async fn list_permissions(
    State(state): State<AppState>,
    Extension(_auth_user): Extension<AuthUser>,
) -> Result<Json<Vec<Permission>>, AppError> {
    let permissions = sqlx::query_as::<_, Permission>("SELECT * FROM permissions ORDER BY name")
        .fetch_all(&state.db)
        .await?;

    Ok(Json(permissions))
}

/// Create a role (requires `role:manage`).
pub async fn create_role(
    State(state): State<AppState>,
    Extension(auth_user): Extension<AuthUser>,
    Path(org_id): Path<Uuid>,
    Json(body): Json<CreateRoleRequest>,
) -> Result<Json<Role>, AppError> {
    require_permission(&state.db, auth_user.user_id, org_id, "role:manage").await?;

    if body.name.trim().is_empty() {
        return Err(AppError::BadRequest("role name is required".into()));
    }

    let role = sqlx::query_as::<_, Role>(
        "INSERT INTO roles (organization_id, name) VALUES ($1, $2)
         RETURNING id, organization_id, name",
    )
    .bind(org_id)
    .bind(&body.name)
    .fetch_one(&state.db)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref db_err) if db_err.constraint().is_some() => {
            AppError::Conflict("a role with that name already exists in this organization".into())
        }
        other => AppError::Database(other),
    })?;

    Ok(Json(role))
}

/// List roles in an organization (requires `org:read`).
pub async fn list_roles(
    State(state): State<AppState>,
    Extension(auth_user): Extension<AuthUser>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<Vec<Role>>, AppError> {
    require_permission(&state.db, auth_user.user_id, org_id, "org:read").await?;

    let roles = sqlx::query_as::<_, Role>(
        "SELECT * FROM roles WHERE organization_id = $1 ORDER BY name",
    )
    .bind(org_id)
    .fetch_all(&state.db)
    .await?;

    Ok(Json(roles))
}

/// Assign a permission to a role (requires `role:manage`).
pub async fn assign_permission_to_role(
    State(state): State<AppState>,
    Extension(auth_user): Extension<AuthUser>,
    Path((org_id, role_id)): Path<(Uuid, Uuid)>,
    Json(body): Json<AssignPermissionRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    require_permission(&state.db, auth_user.user_id, org_id, "role:manage").await?;

    let role_belongs = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM roles WHERE id = $1 AND organization_id = $2)",
    )
    .bind(role_id)
    .bind(org_id)
    .fetch_one(&state.db)
    .await?;
    if !role_belongs {
        return Err(AppError::NotFound);
    }

    let permission_id: Uuid = sqlx::query_scalar("SELECT id FROM permissions WHERE name = $1")
        .bind(&body.permission_name)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| AppError::BadRequest("unknown permission name".into()))?;

    sqlx::query(
        "INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2)
         ON CONFLICT DO NOTHING",
    )
    .bind(role_id)
    .bind(permission_id)
    .execute(&state.db)
    .await?;

    Ok(Json(serde_json::json!({ "message": "permission assigned" })))
}

/// Change a member's role (requires `member:manage`).
pub async fn assign_role_to_member(
    State(state): State<AppState>,
    Extension(auth_user): Extension<AuthUser>,
    Path(org_id): Path<Uuid>,
    Json(body): Json<AssignRoleRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    require_permission(&state.db, auth_user.user_id, org_id, "member:manage").await?;

    let role_belongs = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM roles WHERE id = $1 AND organization_id = $2)",
    )
    .bind(body.role_id)
    .bind(org_id)
    .fetch_one(&state.db)
    .await?;
    if !role_belongs {
        return Err(AppError::BadRequest("that role does not belong to this organization".into()));
    }

    let updated = sqlx::query(
        "UPDATE memberships SET role_id = $1 WHERE user_id = $2 AND organization_id = $3",
    )
    .bind(body.role_id)
    .bind(body.user_id)
    .bind(org_id)
    .execute(&state.db)
    .await?;

    if updated.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }

    Ok(Json(serde_json::json!({ "message": "member role updated" })))
}
