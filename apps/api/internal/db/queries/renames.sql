-- name: GetRepositoryByGithubFullName :one
SELECT id, org_id, github_full_name, github_installation_id, policy_config, created_at, default_branch, rerun_workflow_file, quarantine_yaml_sha, quarantine_yaml_synced_at, quarantine_yaml_error
FROM repositories
WHERE org_id = $1 AND LOWER(github_full_name) = LOWER($2);

-- name: GetOrgGitHubInstallationByID :one
SELECT id, org_id, github_installation_id, github_account_login, allowed_repositories, created_at
FROM org_github_installations
WHERE org_id = $1 AND github_installation_id = $2;

-- name: ListTestSpecsByRepoAndFilePaths :many
SELECT id, org_id, repo_id, test_key, suite, file_path, canonical_name, variant_key, owner_team, current_state, last_seen_at, created_at, updated_at, describe_hierarchy, test_title, owner_source, last_seen_on_default_branch_at, human_locked, human_lock_reason, human_locked_by, human_locked_at, repropose_cooldown_until, last_human_override_reason, last_human_override_by, last_human_override_at
FROM test_specs
WHERE org_id = $1
  AND repo_id = $2
  AND file_path = ANY(sqlc.arg('file_paths')::text[])
  AND current_state <> 'RETIRED'
ORDER BY id ASC;

-- name: ListTestSpecsByKeys :many
SELECT id, org_id, repo_id, test_key, suite, file_path, canonical_name, variant_key, owner_team, current_state, last_seen_at, created_at, updated_at, describe_hierarchy, test_title, owner_source, last_seen_on_default_branch_at, human_locked, human_lock_reason, human_locked_by, human_locked_at, repropose_cooldown_until, last_human_override_reason, last_human_override_by, last_human_override_at
FROM test_specs
WHERE org_id = $1
  AND test_key = ANY(sqlc.arg('test_keys')::text[])
ORDER BY id ASC;

-- name: LockTestSpecsByIDsForUpdate :many
SELECT id, org_id, repo_id, test_key, suite, file_path, canonical_name, variant_key, owner_team, current_state, last_seen_at, created_at, updated_at, describe_hierarchy, test_title, owner_source, last_seen_on_default_branch_at, human_locked, human_lock_reason, human_locked_by, human_locked_at, repropose_cooldown_until, last_human_override_reason, last_human_override_by, last_human_override_at
FROM test_specs
WHERE org_id = $1
  AND id = ANY(sqlc.arg('ids')::uuid[])
ORDER BY id ASC
FOR UPDATE;

-- name: UpdateTestSpecPathAndKey :one
UPDATE test_specs
SET file_path = $3,
    test_key = $4,
    updated_at = now()
WHERE org_id = $1 AND id = $2
RETURNING id, org_id, repo_id, test_key, suite, file_path, canonical_name, variant_key, owner_team, current_state, last_seen_at, created_at, updated_at, describe_hierarchy, test_title, owner_source, last_seen_on_default_branch_at, human_locked, human_lock_reason, human_locked_by, human_locked_at, repropose_cooldown_until, last_human_override_reason, last_human_override_by, last_human_override_at;

-- name: SupersedeInactiveTestSpec :one
UPDATE test_specs
SET test_key = $3,
    current_state = 'RETIRED',
    updated_at = now()
WHERE org_id = $1
  AND id = $2
  AND current_state IN ('HEALTHY', 'RETIRED')
RETURNING id, org_id, repo_id, test_key, suite, file_path, canonical_name, variant_key, owner_team, current_state, last_seen_at, created_at, updated_at, describe_hierarchy, test_title, owner_source, last_seen_on_default_branch_at, human_locked, human_lock_reason, human_locked_by, human_locked_at, repropose_cooldown_until, last_human_override_reason, last_human_override_by, last_human_override_at;

-- name: InsertTestSpecRename :one
INSERT INTO test_spec_renames (
    org_id,
    repo_id,
    test_spec_id,
    superseded_spec_id,
    old_file_path,
    new_file_path,
    old_test_key,
    new_test_key,
    commit_sha,
    pr_number,
    source
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
RETURNING id, org_id, repo_id, test_spec_id, superseded_spec_id, old_file_path, new_file_path, old_test_key, new_test_key, commit_sha, pr_number, source, created_at;

-- name: ListTestSpecRenamesByRepo :many
SELECT id, org_id, repo_id, test_spec_id, superseded_spec_id, old_file_path, new_file_path, old_test_key, new_test_key, commit_sha, pr_number, source, created_at
FROM test_spec_renames
WHERE org_id = $1 AND repo_id = $2
ORDER BY created_at DESC
LIMIT $3;

-- name: UpdateQuarantineFixPRURL :one
UPDATE quarantine_records
SET fix_pr_url = $3,
    updated_at = now()
WHERE org_id = $1
  AND id = $2
  AND resolved_at IS NULL
RETURNING id, org_id, test_spec_id, status, enforcement_mode, reason_summary, owner_handle, created_by_actor, approved_by_user, masked_ci_hits, sla_due_at, quarantined_at, resolved_at, created_at, updated_at, last_confirmed_at, consecutive_passes, recovery_cycle, owner_source, sla_notified_tier, sla_last_notified_at, sla_delivery_status, fix_pr_url, autonomy_origin, reverted_by_user, reverted_at, revert_reason;

-- name: ListActiveQuarantinesMatchingFixPR :many
SELECT
    qr.id AS quarantine_record_id,
    qr.test_spec_id,
    qr.status,
    ts.file_path
FROM quarantine_records qr
JOIN test_specs ts
  ON ts.org_id = qr.org_id AND ts.id = qr.test_spec_id
WHERE qr.org_id = $1
  AND ts.repo_id = $2
  AND qr.resolved_at IS NULL
  AND qr.status IN ('QUARANTINED', 'DIAGNOSING', 'CANDIDATE_RECOVERY')
  AND qr.fix_pr_url <> ''
  AND RTRIM(LOWER(qr.fix_pr_url), '/') = RTRIM(LOWER($3), '/')
ORDER BY ts.id ASC, qr.id ASC;

-- name: ListActiveQuarantinesByRepoFilePaths :many
SELECT
    qr.id AS quarantine_record_id,
    qr.test_spec_id,
    qr.status,
    ts.file_path
FROM quarantine_records qr
JOIN test_specs ts
  ON ts.org_id = qr.org_id AND ts.id = qr.test_spec_id
WHERE qr.org_id = $1
  AND ts.repo_id = $2
  AND qr.resolved_at IS NULL
  AND qr.status IN ('QUARANTINED', 'CANDIDATE_RECOVERY')
  AND ts.file_path = ANY(sqlc.arg('file_paths')::text[])
ORDER BY ts.id ASC, qr.id ASC;
