use axum::{
    extract::{Path, State},
    Extension, Json,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::errors::AppError;
use crate::middleware::require_permission;
use crate::models::AuthUser;
use crate::security::{generate_api_key, sha256_hex};
use crate::AppState;

#[derive(Debug, Deserialize)]
pub struct CreateApiKeyRequest {
    pub name: String,
}

/// Raw API key returned once at creation; only the hash is stored.
#[derive(Debug, Serialize)]
pub struct CreateApiKeyResponse {
    pub id: Uuid,
    pub name: String,
    pub api_key: String,
}

/// Safe view of an API key (no hash exposed).
#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct ApiKeyView {
    pub id: Uuid,
    pub name: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// Create an API key (requires `apikey:manage`).
pub async fn create_api_key(
    State(state): State<AppState>,
    Extension(auth_user): Extension<AuthUser>,
    Path(org_id): Path<Uuid>,
    Json(body): Json<CreateApiKeyRequest>,
) -> Result<Json<CreateApiKeyResponse>, AppError> {
    require_permission(&state.db, auth_user.user_id, org_id, "apikey:manage").await?;

    if body.name.trim().is_empty() {
        return Err(AppError::BadRequest("api key name is required".into()));
    }

    let raw_key = generate_api_key();
    let key_hash = sha256_hex(&raw_key);

    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO api_keys (organization_id, key_hash, name) VALUES ($1, $2, $3)
         RETURNING id",
    )
    .bind(org_id)
    .bind(&key_hash)
    .bind(&body.name)
    .fetch_one(&state.db)
    .await?;

    Ok(Json(CreateApiKeyResponse {
        id,
        name: body.name,
        api_key: raw_key,
    }))
}

/// List API keys (requires `org:read`).
pub async fn list_api_keys(
    State(state): State<AppState>,
    Extension(auth_user): Extension<AuthUser>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<Vec<ApiKeyView>>, AppError> {
    require_permission(&state.db, auth_user.user_id, org_id, "org:read").await?;

    let keys = sqlx::query_as::<_, ApiKeyView>(
        "SELECT id, name, created_at FROM api_keys WHERE organization_id = $1 ORDER BY created_at DESC",
    )
    .bind(org_id)
    .fetch_all(&state.db)
    .await?;

    Ok(Json(keys))
}

/// Revoke an API key (requires `apikey:manage`).
pub async fn revoke_api_key(
    State(state): State<AppState>,
    Extension(auth_user): Extension<AuthUser>,
    Path((org_id, key_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, AppError> {
    require_permission(&state.db, auth_user.user_id, org_id, "apikey:manage").await?;

    let result = sqlx::query("DELETE FROM api_keys WHERE id = $1 AND organization_id = $2")
        .bind(key_id)
        .bind(org_id)
        .execute(&state.db)
        .await?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }

    Ok(Json(serde_json::json!({ "message": "api key revoked" })))
}
