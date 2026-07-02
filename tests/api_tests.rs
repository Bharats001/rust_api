//! Integration tests for the IAM API.
//!
//! These tests spin up the real Axum app (in-process, on a random
//! port) against a real Postgres database, so make sure `DATABASE_URL`
//! points at a throwaway test database before running:
//!
//!   DATABASE_URL=postgres://postgres:postgres@localhost:5432/iam_test \
//!   JWT_SECRET=test-secret-key-please-change \
//!   cargo test

use iam_api::{build_router, config::Config, AppState};
use serde_json::json;
use sqlx::postgres::PgPoolOptions;

/// Boots the app on a random local port and returns its base URL.
async fn spawn_app() -> String {
    let config = Config::from_env();

    let db = PgPoolOptions::new()
        .max_connections(5)
        .connect(&config.database_url)
        .await
        .expect("failed to connect to test database");

    sqlx::migrate!("./migrations")
        .run(&db)
        .await
        .expect("failed to run migrations");

    let state = AppState { db, config };
    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("failed to bind random port");
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    format!("http://{}", addr)
}

/// Generates a unique-ish email per test run so repeated test runs
/// against the same database don't collide on the UNIQUE constraint.
fn unique_email(prefix: &str) -> String {
    let suffix = uuid::Uuid::new_v4();
    format!("{prefix}-{suffix}@example.com")
}

#[tokio::test]
async fn register_then_login_succeeds() {
    let base_url = spawn_app().await;
    let client = reqwest::Client::new();
    let email = unique_email("register-login");

    // Register a brand new user.
    let register_response = client
        .post(format!("{base_url}/auth/register"))
        .json(&json!({
            "email": email,
            "password": "correct-horse-battery-staple"
        }))
        .send()
        .await
        .expect("register request failed");

    assert_eq!(register_response.status(), 200);

    let registered_user: serde_json::Value = register_response
        .json()
        .await
        .expect("failed to parse register response");
    assert_eq!(registered_user["email"], email);
    // The password hash must never be returned to the client.
    assert!(registered_user.get("password_hash").is_none());

    // Now log in with the same credentials.
    let login_response = client
        .post(format!("{base_url}/auth/login"))
        .json(&json!({
            "email": email,
            "password": "correct-horse-battery-staple"
        }))
        .send()
        .await
        .expect("login request failed");

    assert_eq!(login_response.status(), 200);

    let tokens: serde_json::Value = login_response
        .json()
        .await
        .expect("failed to parse login response");
    assert!(tokens["access_token"].is_string());
    assert!(tokens["refresh_token"].is_string());
    assert_eq!(tokens["token_type"], "Bearer");
}

#[tokio::test]
async fn login_with_wrong_password_is_rejected() {
    let base_url = spawn_app().await;
    let client = reqwest::Client::new();
    let email = unique_email("wrong-password");

    client
        .post(format!("{base_url}/auth/register"))
        .json(&json!({ "email": email, "password": "the-real-password" }))
        .send()
        .await
        .expect("register request failed");

    let login_response = client
        .post(format!("{base_url}/auth/login"))
        .json(&json!({ "email": email, "password": "totally-wrong-password" }))
        .send()
        .await
        .expect("login request failed");

    assert_eq!(login_response.status(), 401);
}

#[tokio::test]
async fn access_token_unlocks_the_me_endpoint() {
    let base_url = spawn_app().await;
    let client = reqwest::Client::new();
    let email = unique_email("me-endpoint");

    client
        .post(format!("{base_url}/auth/register"))
        .json(&json!({ "email": email, "password": "correct-horse-battery-staple" }))
        .send()
        .await
        .expect("register request failed");

    let login_response = client
        .post(format!("{base_url}/auth/login"))
        .json(&json!({ "email": email, "password": "correct-horse-battery-staple" }))
        .send()
        .await
        .expect("login request failed");

    let tokens: serde_json::Value = login_response.json().await.unwrap();
    let access_token = tokens["access_token"].as_str().unwrap();

    // Without a token, /auth/me should be rejected.
    let unauthenticated = client
        .get(format!("{base_url}/auth/me"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauthenticated.status(), 401);

    // With the access token, it should succeed and echo the right email.
    let me_response = client
        .get(format!("{base_url}/auth/me"))
        .bearer_auth(access_token)
        .send()
        .await
        .expect("me request failed");

    assert_eq!(me_response.status(), 200);
    let me_body: serde_json::Value = me_response.json().await.unwrap();
    assert_eq!(me_body["email"], email);
}
