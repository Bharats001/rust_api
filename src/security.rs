use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use rand::RngCore;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::errors::AppError;
use crate::models::Claims;

/// Hash a plaintext password using Argon2 with a random salt.
pub fn hash_password(plain: &str) -> Result<String, AppError> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(plain.as_bytes(), &salt)
        .map_err(|_| AppError::Hash)?;
    Ok(hash.to_string())
}

/// Verifies a plaintext password against a previously stored Argon2 hash.
pub fn verify_password(plain: &str, hashed: &str) -> Result<bool, AppError> {
    let parsed_hash = PasswordHash::new(hashed).map_err(|_| AppError::Hash)?;
    let argon2 = Argon2::default();
    Ok(argon2
        .verify_password(plain.as_bytes(), &parsed_hash)
        .is_ok())
}

// JWT access & refresh tokens

pub struct TokenPair {
    pub access_token: String,
    pub refresh_token: String,
    pub refresh_expires_at: chrono::DateTime<Utc>,
}

/// Issue access and refresh JWTs for a user and session.
pub fn issue_token_pair(
    user_id: Uuid,
    session_id: Uuid,
    secret: &str,
    access_minutes: i64,
    refresh_days: i64,
) -> Result<TokenPair, AppError> {
    let now = Utc::now();

    let access_exp = now + Duration::minutes(access_minutes);
    let access_claims = Claims {
        sub: user_id,
        sid: session_id,
        token_type: "access".to_string(),
        iat: now.timestamp() as usize,
        exp: access_exp.timestamp() as usize,
    };
    let access_token = encode(
        &Header::default(),
        &access_claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )?;

    let refresh_exp = now + Duration::days(refresh_days);
    let refresh_claims = Claims {
        sub: user_id,
        sid: session_id,
        token_type: "refresh".to_string(),
        iat: now.timestamp() as usize,
        exp: refresh_exp.timestamp() as usize,
    };
    let refresh_token = encode(
        &Header::default(),
        &refresh_claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )?;

    Ok(TokenPair {
        access_token,
        refresh_token,
        refresh_expires_at: refresh_exp,
    })
}

/// Decode and validate a JWT, returning its claims (no DB checks).
pub fn decode_token(token: &str, secret: &str) -> Result<Claims, AppError> {
    let data = decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &Validation::default(),
    )?;
    Ok(data.claims)
}

// Generic token/key hashing (SHA-256)

/// Hash an arbitrary secret string with SHA-256.
pub fn sha256_hex(value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(value.as_bytes());
    hex::encode(hasher.finalize())
}

/// Generate a random, URL-safe API key prefixed with `iam_`.
pub fn generate_api_key() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("iam_{}", hex::encode(bytes))
}
