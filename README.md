# IAM API
A simple Identity and Access Management (IAM) REST API built with **Rust**, **Axum**, and **PostgreSQL** (via **SQLx**).

## Features
* Register/login with email + password (Argon2 password hashing)
* Access & refresh JWTs, backed by a revocable `sessions` table
* Organizations, memberships, roles, and permissions (RBAC)
* API key issuance for machine-to-machine access
* Audit log table (schema included)

## Project structure
```text
src/
├── main.rs        -> starts the app: config, DB connection, migrations, server
├── lib.rs         -> builds the routes; shared by main.rs and tests
├── config.rs      -> reads environment variables
├── models.rs      -> structs mapped to database tables
├── errors.rs      -> central error type -> HTTP responses
├── middleware.rs  -> JWT auth check + permission checks
├── security.rs    -> password hashing, JWT issue/verify, token/key hashing
├── handlers/
│   ├── auth.rs      -> register, login, refresh, logout, me
│   ├── orgs.rs      -> create/list organizations, add/list members
│   ├── roles.rs     -> create/list roles, permissions, assignments
│   ├── sessions.rs  -> list/revoke own sessions
│   └── apikeys.rs   -> create/list/revoke API keys
├── migrations/
│   └── 0001_init.sql -> full schema + starter permissions
└── tests/
    └── api_tests.rs -> integration tests against a real Postgres
```

## How it works
* **Register** hashes the password with Argon2 and stores it in `users`. Plain passwords are never saved.
* **Login** creates a row in `sessions` and returns an access token (short-lived) and a refresh token (long-lived). Both tokens carry the session ID.
* The **auth middleware** checks the JWT signature/expiry, then verifies that the session still exists in the database. This makes **logout** work instantly by deleting the session.
* **Creating an organization** automatically creates an `admin` role with all permissions and assigns the creator to it.
* **Permission checks** follow: user membership → role → role permissions for the target organization.

## Running it

### With Docker
```bash
cp .env.example .env
docker compose up --build
```

### Without Docker
(requires local PostgreSQL + a recent Rust toolchain)

```bash
createdb iam
cp .env.example .env
cargo run
```
The server starts at `http://localhost:8080` and creates the tables automatically.
Check that it's running:
```bash
curl http://localhost:8080/health
```
Register:
```bash
curl -X POST http://localhost:8080/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"alice@example.com","password":"correct-horse-battery"}'
```

Login:
```bash
curl -X POST http://localhost:8080/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"alice@example.com","password":"correct-horse-battery"}'
```
Use the returned `access_token`:
```bash
curl http://localhost:8080/auth/me \
  -H "Authorization: Bearer <access_token>"
```

## Running the tests
```bash
createdb iam_test
DATABASE_URL=postgres://postgres:postgres@localhost:5432/iam_test \
JWT_SECRET=test-secret-key-please-change \
cargo test
```

## Security notes
Raw API keys and refresh tokens are never stored. Only their SHA-256 hashes are saved. API keys are shown once at creation time, so they must be saved by the user.