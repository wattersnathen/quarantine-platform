-- name: CreateGitHubCheckRun :one
INSERT INTO github_check_runs (
    org_id,
    repo_id,
    test_run_id,
    head_sha,
    check_name
)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (org_id, test_run_id) DO UPDATE
SET updated_at = github_check_runs.updated_at
RETURNING *;

-- name: GetGitHubCheckRunByID :one
SELECT *
FROM github_check_runs
WHERE org_id = $1 AND id = $2;

-- name: GetGitHubCheckRunByIDForUpdate :one
SELECT *
FROM github_check_runs
WHERE org_id = $1 AND id = $2
FOR UPDATE;

-- name: GetGitHubCheckRunByGitHubID :one
SELECT *
FROM github_check_runs
WHERE org_id = $1
  AND repo_id = $2
  AND github_check_run_id = $3;

-- name: ClaimGitHubCheckRunSyncLease :one
UPDATE github_check_runs
SET sync_lease_until = $3,
    updated_at = now()
WHERE org_id = $1
  AND id = $2
  AND (sync_lease_until IS NULL OR sync_lease_until <= now())
RETURNING *;

-- name: ReleaseGitHubCheckRunSyncLease :exec
UPDATE github_check_runs
SET sync_lease_until = NULL,
    updated_at = now()
WHERE org_id = $1
  AND id = $2;

-- name: SaveGitHubCheckRunExternalID :one
UPDATE github_check_runs
SET github_check_run_id = CASE
        WHEN github_check_run_id = 0 THEN $3
        ELSE github_check_run_id
    END,
    github_html_url = CASE
        WHEN $4::text <> '' THEN $4::text
        ELSE github_html_url
    END,
    updated_at = now()
WHERE org_id = $1
  AND id = $2
RETURNING *;

-- name: GetGitHubCheckRunPublishContext :one
SELECT
    cr.id,
    cr.org_id,
    cr.repo_id,
    cr.test_run_id,
    cr.head_sha,
    cr.check_name,
    cr.github_check_run_id,
    cr.github_html_url,
    cr.conclusion,
    cr.sync_status,
    cr.sync_error,
    cr.revision,
    cr.published_revision,
    cr.action_targets,
    cr.last_action_summary,
    cr.sync_lease_until,
    cr.last_synced_at,
    cr.created_at,
    cr.updated_at,
    r.github_full_name,
    r.default_branch,
    r.github_installation_id,
    ogi.github_account_login AS installation_account_login,
    ogi.allowed_repositories AS installation_allowed_repos,
    tr.run_type,
    tr.branch,
    tr.pr_number,
    tr.ci_verdict,
    tr.shadow_mode,
    tr.shadow_verdict,
    tr.resolved_policy,
    tr.manifest_version
FROM github_check_runs cr
JOIN repositories r
  ON r.org_id = cr.org_id AND r.id = cr.repo_id
JOIN test_runs tr
  ON tr.org_id = cr.org_id AND tr.id = cr.test_run_id
LEFT JOIN org_github_installations ogi
  ON ogi.org_id = r.org_id AND ogi.github_installation_id = r.github_installation_id
WHERE cr.org_id = $1
  AND cr.id = $2;

-- name: ListTestRunResultsForCheckRun :many
SELECT
    trr.id,
    trr.test_spec_id,
    trr.raw_outcome,
    trr.effective_outcome,
    trr.structural_hash,
    trr.error_type,
    trr.error_message,
    trr.stack_trace,
    trr.failed_locator,
    trr.duration_ms,
    trr.retry_count,
    trr.shadow_would_skip,
    ts.suite,
    ts.file_path,
    ts.canonical_name,
    ts.variant_key,
    ts.current_state,
    ts.human_locked,
    COALESCE(matched_qr.id, '00000000-0000-0000-0000-000000000000'::uuid)::uuid AS active_quarantine_id,
    COALESCE(matched_qr.test_spec_id, '00000000-0000-0000-0000-000000000000'::uuid)::uuid AS active_quarantine_spec_id,
    COALESCE(matched_qr.variant_key, ts.variant_key)::text AS active_quarantine_variant_key,
    COALESCE(matched_qr.status, '')::text AS active_quarantine_status,
    COALESCE(matched_qr.enforcement_mode, '')::text AS active_enforcement_mode,
    COALESCE(matched_qr.recovery_cycle, 0)::integer AS active_recovery_cycle,
    COALESCE(matched_qr.autonomy_origin, '')::text AS active_autonomy_origin,
    COALESCE(matched_ar.id, '00000000-0000-0000-0000-000000000000'::uuid)::uuid AS pending_approval_id,
    COALESCE(matched_ar.request_type, '')::text AS pending_approval_type,
    COALESCE(matched_ar.recovery_cycle, 0)::integer AS pending_approval_cycle
FROM test_run_results trr
JOIN test_specs ts
  ON ts.org_id = trr.org_id AND ts.id = trr.test_spec_id
LEFT JOIN LATERAL (
    SELECT qr.id, qr.test_spec_id, qts.variant_key, qr.status, qr.enforcement_mode, qr.recovery_cycle, qr.autonomy_origin
    FROM quarantine_records qr
    JOIN test_specs qts
      ON qts.org_id = qr.org_id AND qts.id = qr.test_spec_id
    WHERE qr.org_id = trr.org_id
      AND qr.resolved_at IS NULL
      AND (
          qr.test_spec_id = trr.test_spec_id
          OR (
              qts.repo_id = ts.repo_id
              AND qts.suite = ts.suite
              AND qts.file_path = ts.file_path
              AND qts.canonical_name = ts.canonical_name
              AND qts.variant_key = '*'
          )
      )
    ORDER BY (qr.test_spec_id = trr.test_spec_id) DESC, qr.created_at DESC
    LIMIT 1
) matched_qr ON true
LEFT JOIN LATERAL (
    SELECT ar.id, ar.request_type, ar.recovery_cycle
    FROM approval_requests ar
    WHERE ar.org_id = trr.org_id
      AND ar.quarantine_record_id = matched_qr.id
      AND ar.decision = 'PENDING'
      AND (ar.expires_at IS NULL OR ar.expires_at > now())
      AND (
          (matched_qr.status = 'PROPOSED_QUARANTINE' AND ar.request_type = 'QUARANTINE_PROPOSAL')
          OR (matched_qr.status = 'PROPOSED_UNQUARANTINE' AND ar.request_type = 'UNQUARANTINE_PROPOSAL')
      )
    ORDER BY ar.created_at DESC
    LIMIT 1
) matched_ar ON matched_qr.id IS NOT NULL
WHERE trr.org_id = $1
  AND trr.test_run_id = $2
ORDER BY trr.created_at ASC;

-- name: MarkGitHubCheckRunSynced :one
UPDATE github_check_runs
SET github_check_run_id = CASE
        WHEN github_check_run_id = 0 THEN $3
        ELSE github_check_run_id
    END,
    github_html_url = CASE
        WHEN $4::text <> '' THEN $4::text
        ELSE github_html_url
    END,
    conclusion = $5,
    action_targets = $6,
    published_revision = GREATEST(published_revision, $7),
    sync_status = CASE WHEN revision > $7 THEN 'PENDING' ELSE 'SYNCED' END,
    sync_error = '',
    sync_lease_until = NULL,
    last_synced_at = now(),
    updated_at = now()
WHERE org_id = $1
  AND id = $2
  AND published_revision <= $7
RETURNING *;

-- name: MarkGitHubCheckRunSyncError :one
UPDATE github_check_runs
SET sync_status = CASE WHEN $5::boolean THEN 'FAILED' ELSE sync_status END,
    sync_error = $4,
    sync_lease_until = NULL,
    updated_at = now()
WHERE org_id = $1
  AND id = $2
  AND published_revision < $3
RETURNING *;

-- name: BumpGitHubCheckRunRevision :one
UPDATE github_check_runs
SET revision = revision + 1,
    last_action_summary = CASE
        WHEN $3::text <> '' THEN $3::text
        ELSE last_action_summary
    END,
    sync_status = 'PENDING',
    updated_at = now()
WHERE org_id = $1
  AND id = $2
RETURNING *;

-- name: ListGitHubCheckRunsByRepo :many
SELECT *
FROM github_check_runs
WHERE org_id = $1
  AND repo_id = $2
ORDER BY created_at DESC
LIMIT $3;
