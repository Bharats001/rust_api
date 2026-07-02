use axum::{
    extract::{Path, State},
    Extension, Json,
};
use chrono::Utc;
use serde::Serialize;
use uuid::Uuid;

use crate::errors::AppError;
use crate::models::AuthUser;
use crate::AppState;

/// A safe view of a session that never exposes the stored token hash.
#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct SessionView {
    pub id: Uuid,
    pub created_at: chrono::DateTime<Utc>,
    pub expires_at: chrono::DateTime<Utc>,
}

/// List caller's active sessions (GET /sessions).
pub async fn list_sessions(
    State(state): State<AppState>,
    Extension(auth_user): Extension<AuthUser>,
) -> Result<Json<Vec<SessionView>>, AppError> {
    let sessions = sqlx::query_as::<_, SessionView>(
        "SELECT id, created_at, expires_at
         FROM sessions
         WHERE user_id = $1 AND expires_at > $2
         ORDER BY created_at DESC",
    )
    .bind(auth_user.user_id)
    .bind(Utc::now())
    .fetch_all(&state.db)
    .await?;

    Ok(Json(sessions))
}

/// Revoke one of the caller's sessions (DELETE /sessions/:session_id).
pub async fn revoke_session(
    State(state): State<AppState>,
    Extension(auth_user): Extension<AuthUser>,
    Path(session_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let result = sqlx::query("DELETE FROM sessions WHERE id = $1 AND user_id = $2")
        .bind(session_id)
        .bind(auth_user.user_id)
        .execute(&state.db)
        .await?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }

    Ok(Json(serde_json::json!({ "message": "session revoked" })))
}
