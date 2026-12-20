-- +goose Up
-- +goose StatementBegin
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS vector;

-- Ensure non-superuser application role exists without embedding a password in migrations.
-- Fails closed (NOLOGIN) if ops forgot to pre-provision app_user with a managed secret in prod.
-- Local Docker dev provisions LOGIN via infra/postgres/init-roles.sql; tests grant ephemeral LOGIN.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
        CREATE ROLE app_user NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

-- Helper function for RLS policies: treats unset or empty GUC as NULL so comparisons fail closed.
CREATE OR REPLACE FUNCTION current_app_org_id() RETURNS UUID
LANGUAGE sql
STABLE
AS $$
    SELECT NULLIF(current_setting('app.current_org_id', true), '')::UUID;
$$;

CREATE TABLE organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    external_auth_org_id TEXT UNIQUE,
    plan_limits JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE organizations FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON organizations
    USING (id = current_app_org_id())
    WITH CHECK (id = current_app_org_id());

CREATE TABLE org_memberships (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    external_user_id TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member', 'viewer')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, external_user_id)
);

CREATE INDEX idx_org_memberships_org_user ON org_memberships (org_id, external_user_id);

ALTER TABLE org_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE org_memberships FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON org_memberships
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

CREATE TABLE repositories (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    github_full_name TEXT NOT NULL,
    github_installation_id BIGINT,
    policy_config JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, github_full_name),
    UNIQUE (org_id, id)
);

CREATE INDEX idx_repositories_org_created_at ON repositories (org_id, created_at DESC);
CREATE INDEX idx_repositories_org_installation ON repositories (org_id, github_installation_id)
    WHERE github_installation_id IS NOT NULL;

ALTER TABLE repositories ENABLE ROW LEVEL SECURITY;
ALTER TABLE repositories FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON repositories
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

CREATE TABLE api_keys (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    repo_id UUID,
    name TEXT NOT NULL DEFAULT '',
    key_prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    actor_type TEXT NOT NULL CHECK (actor_type IN ('ci', 'agent', 'user')),
    scopes TEXT[] NOT NULL DEFAULT '{}',
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (org_id, repo_id) REFERENCES repositories(org_id, id) ON DELETE CASCADE,
    CONSTRAINT chk_agent_cannot_approve CHECK (
        actor_type <> 'agent' OR NOT ('quarantine:approve' = ANY(scopes))
    )
);

CREATE INDEX idx_api_keys_org_created_at ON api_keys (org_id, created_at DESC);
CREATE INDEX idx_api_keys_org_repo ON api_keys (org_id, repo_id)
    WHERE repo_id IS NOT NULL;

ALTER TABLE api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_keys FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON api_keys
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

-- Narrow SECURITY DEFINER lookup used strictly at the auth boundary to resolve
-- an incoming API key hash to its owning org_id without weakening RLS on api_keys.
CREATE OR REPLACE FUNCTION auth_lookup_api_key(p_key_hash TEXT)
RETURNS SETOF api_keys
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT ak.*
    FROM api_keys ak
    WHERE ak.key_hash = p_key_hash
      AND ak.revoked_at IS NULL
    LIMIT 1;
$$;

REVOKE ALL ON FUNCTION auth_lookup_api_key(TEXT) FROM PUBLIC;

GRANT USAGE ON SCHEMA public TO app_user;
GRANT SELECT, UPDATE ON TABLE organizations TO app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE org_memberships, repositories, api_keys TO app_user;
GRANT EXECUTE ON FUNCTION current_app_org_id() TO app_user;
GRANT EXECUTE ON FUNCTION auth_lookup_api_key(TEXT) TO app_user;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP FUNCTION IF EXISTS auth_lookup_api_key(TEXT);
DROP TABLE IF EXISTS api_keys;
DROP TABLE IF EXISTS repositories;
DROP TABLE IF EXISTS org_memberships;
DROP TABLE IF EXISTS organizations;
DROP FUNCTION IF EXISTS current_app_org_id();
-- +goose StatementEnd
