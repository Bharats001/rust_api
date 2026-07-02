-- ============================================================
-- 0001_init.sql
-- Initial schema for the IAM (Identity & Access Management) API
-- ============================================================

-- We need this extension so we can let Postgres generate UUIDs for us.
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ------------------------------------------------------------
-- users: every person who can log in to the system
-- ------------------------------------------------------------
CREATE TABLE users (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email         VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ------------------------------------------------------------
-- organizations: a "tenant" / workspace that users belong to
-- ------------------------------------------------------------
CREATE TABLE organizations (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name       VARCHAR(255) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ------------------------------------------------------------
-- roles: a named role that belongs to a single organization
-- e.g. "admin", "member", "viewer"
-- ------------------------------------------------------------
CREATE TABLE roles (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name            VARCHAR(100) NOT NULL,
    UNIQUE (organization_id, name)
);

-- ------------------------------------------------------------
-- permissions: a global catalogue of things a role can be allowed to do
-- e.g. "org:read", "org:write", "role:manage"
-- ------------------------------------------------------------
CREATE TABLE permissions (
    id   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(100) NOT NULL UNIQUE
);

-- ------------------------------------------------------------
-- role_permissions: many-to-many between roles and permissions
-- ------------------------------------------------------------
CREATE TABLE role_permissions (
    role_id       UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id UUID NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);

-- ------------------------------------------------------------
-- memberships: links a user to an organization with a single role
-- ------------------------------------------------------------
CREATE TABLE memberships (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    role_id         UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (user_id, organization_id)
);

-- ------------------------------------------------------------
-- sessions: an active login session for a user.
-- The "token" column stores a SHA-256 hash of the refresh token,
-- never the raw token, so the DB never holds a usable secret.
-- ------------------------------------------------------------
CREATE TABLE sessions (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token      VARCHAR(255) NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ------------------------------------------------------------
-- api_keys: machine credentials scoped to an organization.
-- Just like sessions, we only ever store a hash of the key.
-- ------------------------------------------------------------
CREATE TABLE api_keys (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    key_hash        VARCHAR(255) NOT NULL UNIQUE,
    name            VARCHAR(255) NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ------------------------------------------------------------
-- audit_logs: a simple trail of "who did what"
-- ------------------------------------------------------------
CREATE TABLE audit_logs (
    id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_id  UUID REFERENCES users(id) ON DELETE SET NULL,
    action    VARCHAR(255) NOT NULL,
    resource  VARCHAR(255) NOT NULL,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ------------------------------------------------------------
-- Helpful indexes
-- ------------------------------------------------------------
CREATE INDEX idx_memberships_user_id ON memberships(user_id);
CREATE INDEX idx_memberships_org_id ON memberships(organization_id);
CREATE INDEX idx_sessions_user_id ON sessions(user_id);
CREATE INDEX idx_api_keys_org_id ON api_keys(organization_id);
CREATE INDEX idx_role_permissions_role_id ON role_permissions(role_id);

-- ------------------------------------------------------------
-- Seed a handful of common permissions so the app is usable
-- right after the migration runs.
-- ------------------------------------------------------------
INSERT INTO permissions (name) VALUES
    ('org:read'),
    ('org:write'),
    ('role:manage'),
    ('member:manage'),
    ('apikey:manage');
