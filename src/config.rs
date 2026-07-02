use std::env;

/// App settings loaded from environment variables.
#[derive(Debug, Clone)]
pub struct Config {
    pub database_url: String,
    pub jwt_secret: String,
    pub access_token_minutes: i64,
    pub refresh_token_days: i64,
    pub port: u16,
}

impl Config {
    /// Read configuration from the environment (panics on missing values).
    pub fn from_env() -> Self {
        // Load a local `.env` file if present.
        dotenvy::dotenv().ok();

        let database_url = env::var("DATABASE_URL")
            .expect("DATABASE_URL must be set (e.g. postgres://user:pass@localhost/iam)");

        let jwt_secret = env::var("JWT_SECRET")
            .expect("JWT_SECRET must be set to a long random string");

        let access_token_minutes = env::var("ACCESS_TOKEN_MINUTES")
            .unwrap_or_else(|_| "15".to_string())
            .parse()
            .expect("ACCESS_TOKEN_MINUTES must be a number");

        let refresh_token_days = env::var("REFRESH_TOKEN_DAYS")
            .unwrap_or_else(|_| "7".to_string())
            .parse()
            .expect("REFRESH_TOKEN_DAYS must be a number");

        let port = env::var("PORT")
            .unwrap_or_else(|_| "8080".to_string())
            .parse()
            .expect("PORT must be a number");

        Config {
            database_url,
            jwt_secret,
            access_token_minutes,
            refresh_token_days,
            port,
        }
    }
}
