use axum::{
    extract::{Path, State},
    Extension, Json,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::errors::AppError;
use crate::middleware::require_permission;
use crate::models::{AuthUser, Membership, Organization};
use crate::AppState;

// DTOs

#[derive(Debug, Deserialize)]
pub struct CreateOrgRequest {
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct AddMemberRequest {
    pub email: String,
    pub role_id: Uuid,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct MemberView {
    pub membership_id: Uuid,
    pub user_id: Uuid,
    pub email: String,
    pub role_id: Uuid,
    pub role_name: String,
}

// Handlers

/// Create an organization and bootstrap an admin role.
pub async fn create_org(
    State(state): State<AppState>,
    Extension(auth_user): Extension<AuthUser>,
    Json(body): Json<CreateOrgRequest>,
) -> Result<Json<Organization>, AppError> {
    if body.name.trim().is_empty() {
        return Err(AppError::BadRequest("organization name is required".into()));
    }

    let mut tx = state.db.begin().await?;

    let org = sqlx::query_as::<_, Organization>(
        "INSERT INTO organizations (name) VALUES ($1) RETURNING id, name, created_at",
    )
    .bind(&body.name)
    .fetch_one(&mut *tx)
    .await?;

    // Every new organization gets a default "admin" role.
    let admin_role_id: Uuid = sqlx::query_scalar(
        "INSERT INTO roles (organization_id, name) VALUES ($1, 'admin') RETURNING id",
    )
    .bind(org.id)
    .fetch_one(&mut *tx)
    .await?;

    // Attach every existing global permission to that admin role so the
    // creator can immediately manage the org.
    sqlx::query(
        "INSERT INTO role_permissions (role_id, permission_id)
         SELECT $1, id FROM permissions",
    )
    .bind(admin_role_id)
    .execute(&mut *tx)
    .await?;

    // Make the creator a member with the admin role.
    sqlx::query(
        "INSERT INTO memberships (user_id, organization_id, role_id) VALUES ($1, $2, $3)",
    )
    .bind(auth_user.user_id)
    .bind(org.id)
    .bind(admin_role_id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(Json(org))
}

/// List organizations the caller is a member of.
pub async fn list_orgs(
    State(state): State<AppState>,
    Extension(auth_user): Extension<AuthUser>,
) -> Result<Json<Vec<Organization>>, AppError> {
    let orgs = sqlx::query_as::<_, Organization>(
        "SELECT o.id, o.name, o.created_at
         FROM organizations o
         JOIN memberships m ON m.organization_id = o.id
         WHERE m.user_id = $1
         ORDER BY o.created_at DESC",
    )
    .bind(auth_user.user_id)
    .fetch_all(&state.db)
    .await?;

    Ok(Json(orgs))
}

/// Add an existing user to an organization (requires `member:manage`).
pub async fn add_member(
    State(state): State<AppState>,
    Extension(auth_user): Extension<AuthUser>,
    Path(org_id): Path<Uuid>,
    Json(body): Json<AddMemberRequest>,
) -> Result<Json<Membership>, AppError> {
    require_permission(&state.db, auth_user.user_id, org_id, "member:manage").await?;

    let target_user_id: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
        .bind(&body.email)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| AppError::NotFound)?;

    // Ensure the role belongs to this organization.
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

    let membership = sqlx::query_as::<_, Membership>(
        "INSERT INTO memberships (user_id, organization_id, role_id)
         VALUES ($1, $2, $3)
         RETURNING id, user_id, organization_id, role_id, created_at",
    )
    .bind(target_user_id)
    .bind(org_id)
    .bind(body.role_id)
    .fetch_one(&state.db)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref db_err) if db_err.constraint().is_some() => {
            AppError::Conflict("that user is already a member of this organization".into())
        }
        other => AppError::Database(other),
    })?;

    Ok(Json(membership))
}

/// List members of an organization (requires `org:read`).
pub async fn list_members(
    State(state): State<AppState>,
    Extension(auth_user): Extension<AuthUser>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<Vec<MemberView>>, AppError> {
    require_permission(&state.db, auth_user.user_id, org_id, "org:read").await?;

    let members = sqlx::query_as::<_, MemberView>(
        "SELECT m.id AS membership_id, u.id AS user_id, u.email, r.id AS role_id, r.name AS role_name
         FROM memberships m
         JOIN users u ON u.id = m.user_id
         JOIN roles r ON r.id = m.role_id
         WHERE m.organization_id = $1
         ORDER BY u.email",
    )
    .bind(org_id)
    .fetch_all(&state.db)
    .await?;

    Ok(Json(members))
}
