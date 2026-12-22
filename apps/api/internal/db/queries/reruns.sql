-- name: ListRiverOrgIDs :many
SELECT river_list_org_ids()::uuid AS org_id;

-- name: CreateRerunJob :one
INSERT INTO rerun_jobs (
    org_id,
    repo_id,
    quarantine_record_id,
    test_spec_id,
    mode,
    trigger_reason,
    ref,
    target_iterations,
    created_by_actor
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
RETURNING id, org_id, repo_id, quarantine_record_id, test_spec_id, mode, trigger_reason, ref, target_iterations, passed_iterations, failed_iterations, github_workflow_run_id, status, error_message, created_by_actor, dispatched_at, completed_at, created_at, updated_at;

-- name: GetRerunJobByID :one
SELECT id, org_id, repo_id, quarantine_record_id, test_spec_id, mode, trigger_reason, ref, target_iterations, passed_iterations, failed_iterations, github_workflow_run_id, status, error_message, created_by_actor, dispatched_at, completed_at, created_at, updated_at
FROM rerun_jobs
WHERE org_id = $1 AND id = $2;

-- name: GetRerunJobByIDForUpdate :one
SELECT id, org_id, repo_id, quarantine_record_id, test_spec_id, mode, trigger_reason, ref, target_iterations, passed_iterations, failed_iterations, github_workflow_run_id, status, error_message, created_by_actor, dispatched_at, completed_at, created_at, updated_at
FROM rerun_jobs
WHERE org_id = $1 AND id = $2
FOR UPDATE;

-- name: GetRerunJobDispatchContext :one
SELECT
    rj.id,
    rj.org_id,
    rj.repo_id,
    rj.quarantine_record_id,
    rj.test_spec_id,
    rj.mode,
    rj.trigger_reason,
    rj.ref,
    rj.target_iterations,
    rj.status,
    r.github_full_name,
    r.default_branch,
    r.rerun_workflow_file,
    ts.suite,
    ts.file_path,
    ts.test_title,
    ts.canonical_name,
    ts.variant_key
FROM rerun_jobs rj
JOIN repositories r
  ON r.org_id = rj.org_id AND r.id = rj.repo_id
JOIN test_specs ts
  ON ts.org_id = rj.org_id AND ts.id = rj.test_spec_id
WHERE rj.org_id = $1 AND rj.id = $2;

-- name: ListRerunJobsByRecord :many
SELECT id, org_id, repo_id, quarantine_record_id, test_spec_id, mode, trigger_reason, ref, target_iterations, passed_iterations, failed_iterations, github_workflow_run_id, status, error_message, created_by_actor, dispatched_at, completed_at, created_at, updated_at
FROM rerun_jobs
WHERE org_id = $1 AND quarantine_record_id = $2
ORDER BY created_at DESC
LIMIT $3;

-- name: GetActiveRerunJobByRecordAndMode :one
SELECT id, org_id, repo_id, quarantine_record_id, test_spec_id, mode, trigger_reason, ref, target_iterations, passed_iterations, failed_iterations, github_workflow_run_id, status, error_message, created_by_actor, dispatched_at, completed_at, created_at, updated_at
FROM rerun_jobs
WHERE org_id = $1
  AND quarantine_record_id = $2
  AND mode = $3
  AND status IN ('PENDING', 'DISPATCHED', 'RUNNING')
LIMIT 1;

-- name: MarkRerunJobDispatched :one
UPDATE rerun_jobs
SET status = 'DISPATCHED',
    github_workflow_run_id = COALESCE(NULLIF($3, ''), github_workflow_run_id),
    dispatched_at = COALESCE(dispatched_at, now()),
    error_message = '',
    updated_at = now()
WHERE org_id = $1 AND id = $2
RETURNING id, org_id, repo_id, quarantine_record_id, test_spec_id, mode, trigger_reason, ref, target_iterations, passed_iterations, failed_iterations, github_workflow_run_id, status, error_message, created_by_actor, dispatched_at, completed_at, created_at, updated_at;

-- name: MarkRerunJobDispatchError :one
UPDATE rerun_jobs
SET error_message = $3,
    status = CASE WHEN $4::boolean THEN 'FAILED' ELSE status END,
    completed_at = CASE WHEN $4::boolean THEN now() ELSE completed_at END,
    updated_at = now()
WHERE org_id = $1 AND id = $2
RETURNING id, org_id, repo_id, quarantine_record_id, test_spec_id, mode, trigger_reason, ref, target_iterations, passed_iterations, failed_iterations, github_workflow_run_id, status, error_message, created_by_actor, dispatched_at, completed_at, created_at, updated_at;

-- name: UpdateRerunJobProgress :one
UPDATE rerun_jobs
SET passed_iterations = $3,
    failed_iterations = $4,
    status = $5,
    github_workflow_run_id = COALESCE(NULLIF($6, ''), github_workflow_run_id),
    completed_at = $7,
    updated_at = now()
WHERE org_id = $1 AND id = $2
RETURNING id, org_id, repo_id, quarantine_record_id, test_spec_id, mode, trigger_reason, ref, target_iterations, passed_iterations, failed_iterations, github_workflow_run_id, status, error_message, created_by_actor, dispatched_at, completed_at, created_at, updated_at;

-- name: HasVerifiedBurnInForRecord :one
SELECT EXISTS (
    SELECT 1
    FROM rerun_jobs
    WHERE org_id = $1
      AND quarantine_record_id = $2
      AND mode = 'BURN_IN'
      AND status = 'PASSED'
      AND failed_iterations = 0
      AND passed_iterations >= $3
)::boolean AS verified;

-- name: ListHeartbeatCandidatesForOrg :many
SELECT
    qr.id AS quarantine_record_id,
    qr.test_spec_id,
    ts.repo_id,
    qr.enforcement_mode,
    qr.last_confirmed_at,
    qr.quarantined_at,
    qr.created_at,
    r.default_branch
FROM quarantine_records qr
JOIN test_specs ts
  ON ts.org_id = qr.org_id AND ts.id = qr.test_spec_id
JOIN repositories r
  ON r.org_id = ts.org_id AND r.id = ts.repo_id
WHERE qr.org_id = $1
  AND qr.resolved_at IS NULL
  AND qr.status = 'QUARANTINED'
  AND NOT EXISTS (
      SELECT 1
      FROM rerun_jobs rj
      WHERE rj.org_id = qr.org_id
        AND rj.quarantine_record_id = qr.id
        AND rj.mode = 'HEARTBEAT'
        AND rj.status IN ('PENDING', 'DISPATCHED', 'RUNNING')
  )
ORDER BY COALESCE(qr.last_confirmed_at, qr.quarantined_at, qr.created_at) ASC;
