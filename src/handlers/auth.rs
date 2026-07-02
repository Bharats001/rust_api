use axum::{extract::State, Extension, Json};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::errors::AppError;
use crate::models::{AuthUser, User, UserPublic};
use crate::security::{decode_token, hash_password, issue_token_pair, sha256_hex, verify_password};
use crate::AppState;

// DTOs

#[derive(Debug, Deserialize)]
pub struct RegisterRequest {
    pub email: String,
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
}

#[derive(Debug, Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,
}

#[derive(Debug, Deserialize)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

#[derive(Debug, Serialize)]
pub struct AccessTokenResponse {
    pub access_token: String,
    pub token_type: String,
}

// Handlers

/// Register a new user (POST /auth/register)
pub async fn register(
    State(state): State<AppState>,
    Json(body): Json<RegisterRequest>,
) -> Result<Json<UserPublic>, AppError> {
    if body.email.trim().is_empty() || !body.email.contains('@') {
        return Err(AppError::BadRequest("a valid email is required".into()));
    }
    if body.password.len() < 8 {
        return Err(AppError::BadRequest(
            "password must be at least 8 characters".into(),
        ));
    }

    // Reject duplicate emails politely.
    let existing = sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM users WHERE email = $1)")
        .bind(&body.email)
        .fetch_one(&state.db)
        .await?;
    if existing {
        return Err(AppError::Conflict("an account with that email already exists".into()));
    }

    let password_hash = hash_password(&body.password)?;

    let user = sqlx::query_as::<_, User>(
        "INSERT INTO users (email, password_hash) VALUES ($1, $2)
         RETURNING id, email, password_hash, created_at",
    )
    .bind(&body.email)
    .bind(&password_hash)
    .fetch_one(&state.db)
    .await?;

    Ok(Json(user.into()))
}

/// Log in and create a session (POST /auth/login)
pub async fn login(
    State(state): State<AppState>,
    Json(body): Json<LoginRequest>,
) -> Result<Json<TokenResponse>, AppError> {
    let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE email = $1")
        .bind(&body.email)
        .fetch_optional(&state.db)
        .await?
        .ok_or(AppError::Unauthorized)?;

    let valid = verify_password(&body.password, &user.password_hash)?;
    if !valid {
        return Err(AppError::Unauthorized);
    }

    // Create session and issue access/refresh tokens.
    let session_id = Uuid::new_v4();
    let pair = issue_token_pair(
        user.id,
        session_id,
        &state.config.jwt_secret,
        state.config.access_token_minutes,
        state.config.refresh_token_days,
    )?;

    let refresh_hash = sha256_hex(&pair.refresh_token);

    sqlx::query(
        "INSERT INTO sessions (id, user_id, token, expires_at) VALUES ($1, $2, $3, $4)",
    )
    .bind(session_id)
    .bind(user.id)
    .bind(&refresh_hash)
    .bind(pair.refresh_expires_at)
    .execute(&state.db)
    .await?;

    Ok(Json(TokenResponse {
        access_token: pair.access_token,
        refresh_token: pair.refresh_token,
        token_type: "Bearer".to_string(),
    }))
}

/// Refresh: exchange a valid refresh token for a new access token.
pub async fn refresh(
    State(state): State<AppState>,
    Json(body): Json<RefreshRequest>,
) -> Result<Json<AccessTokenResponse>, AppError> {
    let claims = decode_token(&body.refresh_token, &state.config.jwt_secret)?;
    if claims.token_type != "refresh" {
        return Err(AppError::Unauthorized);
    }

    let refresh_hash = sha256_hex(&body.refresh_token);

    // Ensure stored hash matches and session is active.
    let session_row = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (
            SELECT 1 FROM sessions
            WHERE id = $1 AND user_id = $2 AND token = $3 AND expires_at > $4
        )",
    )
    .bind(claims.sid)
    .bind(claims.sub)
    .bind(&refresh_hash)
    .bind(Utc::now())
    .fetch_one(&state.db)
    .await?;

    if !session_row {
        return Err(AppError::Unauthorized);
    }

    let pair = issue_token_pair(
        claims.sub,
        claims.sid,
        &state.config.jwt_secret,
        state.config.access_token_minutes,
        state.config.refresh_token_days,
    )?;

    Ok(Json(AccessTokenResponse {
        access_token: pair.access_token,
        token_type: "Bearer".to_string(),
    }))
}

/// Logout: delete the caller's session.
pub async fn logout(
    State(state): State<AppState>,
    Extension(auth_user): Extension<AuthUser>,
) -> Result<Json<serde_json::Value>, AppError> {
    sqlx::query("DELETE FROM sessions WHERE id = $1 AND user_id = $2")
        .bind(auth_user.session_id)
        .bind(auth_user.user_id)
        .execute(&state.db)
        .await?;

    Ok(Json(serde_json::json!({ "message": "logged out" })))
}

/// GET /auth/me
pub async fn me(
    State(state): State<AppState>,
    Extension(auth_user): Extension<AuthUser>,
) -> Result<Json<UserPublic>, AppError> {
    let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1")
        .bind(auth_user.user_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;

    Ok(Json(user.into()))
}
