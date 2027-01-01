-- name: LookupAPIKeyByHash :one
SELECT id, org_id, repo_id, actor_type, scopes
FROM auth_lookup_api_key($1);

-- name: ResolveExternalOrg :one
SELECT auth_resolve_external_org(
    sqlc.arg('external_org_id')::text,
    sqlc.arg('org_slug')::text,
    sqlc.arg('org_name')::text
)::uuid AS org_id;

-- name: GetOrganizationByID :one
SELECT id, slug, name, external_auth_org_id, plan_limits, created_at
FROM organizations
WHERE id = $1;

-- name: UpdateOrganizationName :one
UPDATE organizations
SET name = $2
WHERE id = $1
RETURNING id, slug, name, external_auth_org_id, plan_limits, created_at;

-- name: UpdateOrganizationPolicy :one
UPDATE organizations
SET plan_limits = $2
WHERE id = $1
RETURNING id, slug, name, external_auth_org_id, plan_limits, created_at;

-- name: ListOrgMemberships :many
SELECT id, org_id, external_user_id, role, created_at
FROM org_memberships
WHERE org_id = $1
ORDER BY created_at ASC;

-- name: CreateRepository :one
INSERT INTO repositories (org_id, github_full_name, github_installation_id, policy_config)
VALUES ($1, $2, $3, $4)
RETURNING id, org_id, github_full_name, github_installation_id, policy_config, created_at, default_branch, rerun_workflow_file, quarantine_yaml_sha, quarantine_yaml_synced_at, quarantine_yaml_error;

-- name: GetRepositoryByID :one
SELECT id, org_id, github_full_name, github_installation_id, policy_config, created_at, default_branch, rerun_workflow_file, quarantine_yaml_sha, quarantine_yaml_synced_at, quarantine_yaml_error
FROM repositories
WHERE org_id = $1 AND id = $2;

-- name: GetRepositoryByFullName :one
SELECT id, org_id, github_full_name, github_installation_id, policy_config, created_at, default_branch, rerun_workflow_file, quarantine_yaml_sha, quarantine_yaml_synced_at, quarantine_yaml_error
FROM repositories
WHERE org_id = $1 AND lower(github_full_name) = lower($2);

-- name: ListRepositories :many
SELECT id, org_id, github_full_name, github_installation_id, policy_config, created_at, default_branch, rerun_workflow_file, quarantine_yaml_sha, quarantine_yaml_synced_at, quarantine_yaml_error
FROM repositories
WHERE org_id = $1
ORDER BY created_at DESC;

-- name: UpdateRepositoryPolicy :one
UPDATE repositories
SET policy_config = $3,
    quarantine_yaml_sha = $4,
    quarantine_yaml_synced_at = $5,
    quarantine_yaml_error = $6
WHERE org_id = $1 AND id = $2
RETURNING id, org_id, github_full_name, github_installation_id, policy_config, created_at, default_branch, rerun_workflow_file, quarantine_yaml_sha, quarantine_yaml_synced_at, quarantine_yaml_error;

-- name: RecordRepositoryYAMLSyncError :one
UPDATE repositories
SET quarantine_yaml_error = $3
WHERE org_id = $1 AND id = $2
RETURNING id, org_id, github_full_name, github_installation_id, policy_config, created_at, default_branch, rerun_workflow_file, quarantine_yaml_sha, quarantine_yaml_synced_at, quarantine_yaml_error;

-- name: UpdateRepositoryGitHubInstallation :one
UPDATE repositories
SET github_installation_id = $3
WHERE org_id = $1 AND id = $2
RETURNING id, org_id, github_full_name, github_installation_id, policy_config, created_at, default_branch, rerun_workflow_file, quarantine_yaml_sha, quarantine_yaml_synced_at, quarantine_yaml_error;

-- name: CreateAPIKey :one
INSERT INTO api_keys (org_id, repo_id, name, key_prefix, key_hash, actor_type, scopes)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING id, org_id, repo_id, name, key_prefix, actor_type, scopes, last_used_at, revoked_at, created_at;

-- name: GetAPIKeyByID :one
SELECT id, org_id, repo_id, name, key_prefix, actor_type, scopes, last_used_at, revoked_at, created_at
FROM api_keys
WHERE org_id = $1 AND id = $2;

-- name: ListAPIKeys :many
SELECT id, org_id, repo_id, name, key_prefix, actor_type, scopes, last_used_at, revoked_at, created_at
FROM api_keys
WHERE org_id = $1
ORDER BY created_at DESC;

-- name: RevokeAPIKey :one
UPDATE api_keys
SET revoked_at = now()
WHERE org_id = $1 AND id = $2 AND revoked_at IS NULL
RETURNING id, org_id, repo_id, name, key_prefix, actor_type, scopes, last_used_at, revoked_at, created_at;

-- name: TouchAPIKeyLastUsed :exec
UPDATE api_keys
SET last_used_at = now()
WHERE org_id = $1 AND id = $2;
