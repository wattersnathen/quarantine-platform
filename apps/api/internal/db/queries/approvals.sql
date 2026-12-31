-- name: CreateApprovalRequest :one
INSERT INTO approval_requests (
    org_id,
    repo_id,
    quarantine_record_id,
    test_spec_id,
    request_type,
    proposed_by_actor,
    proposed_by_actor_type,
    recovery_cycle,
    evidence_payload,
    expires_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
RETURNING id, org_id, repo_id, quarantine_record_id, test_spec_id, request_type, proposed_by_actor, proposed_by_actor_type, recovery_cycle, evidence_payload, decision, decided_by_user, decision_surface, decision_notes, expires_at, decided_at, created_at, updated_at;

-- name: GetApprovalRequestByIDForUpdate :one
SELECT id, org_id, repo_id, quarantine_record_id, test_spec_id, request_type, proposed_by_actor, proposed_by_actor_type, recovery_cycle, evidence_payload, decision, decided_by_user, decision_surface, decision_notes, expires_at, decided_at, created_at, updated_at
FROM approval_requests
WHERE org_id = $1 AND id = $2
FOR UPDATE;

-- name: GetPendingApprovalByRecordAndTypeForUpdate :one
SELECT id, org_id, repo_id, quarantine_record_id, test_spec_id, request_type, proposed_by_actor, proposed_by_actor_type, recovery_cycle, evidence_payload, decision, decided_by_user, decision_surface, decision_notes, expires_at, decided_at, created_at, updated_at
FROM approval_requests
WHERE org_id = $1
  AND quarantine_record_id = $2
  AND request_type = $3
  AND decision = 'PENDING'
FOR UPDATE;

-- name: GetApprovalRequestDetailByID :one
SELECT
    ar.id,
    ar.org_id,
    ar.repo_id,
    r.github_full_name AS repo_github_full_name,
    ar.quarantine_record_id,
    ar.test_spec_id,
    ar.request_type,
    ar.proposed_by_actor,
    ar.proposed_by_actor_type,
    ar.recovery_cycle,
    ar.evidence_payload,
    ar.decision,
    ar.decided_by_user,
    ar.decision_surface,
    ar.decision_notes,
    ar.expires_at,
    ar.decided_at,
    ar.created_at,
    ar.updated_at,
    qr.status AS quarantine_status,
    qr.enforcement_mode,
    qr.reason_summary,
    qr.owner_handle,
    ts.test_key,
    ts.suite,
    ts.file_path,
    ts.canonical_name,
    ts.variant_key,
    ts.owner_team
FROM approval_requests ar
JOIN repositories r
  ON r.org_id = ar.org_id AND r.id = ar.repo_id
JOIN quarantine_records qr
  ON qr.org_id = ar.org_id AND qr.id = ar.quarantine_record_id
JOIN test_specs ts
  ON ts.org_id = ar.org_id AND ts.id = ar.test_spec_id
WHERE ar.org_id = $1 AND ar.id = $2;

-- name: ListApprovalRequests :many
SELECT
    ar.id,
    ar.org_id,
    ar.repo_id,
    r.github_full_name AS repo_github_full_name,
    ar.quarantine_record_id,
    ar.test_spec_id,
    ar.request_type,
    ar.proposed_by_actor,
    ar.proposed_by_actor_type,
    ar.recovery_cycle,
    ar.evidence_payload,
    ar.decision,
    ar.decided_by_user,
    ar.decision_surface,
    ar.decision_notes,
    ar.expires_at,
    ar.decided_at,
    ar.created_at,
    ar.updated_at,
    qr.status AS quarantine_status,
    qr.enforcement_mode,
    qr.reason_summary,
    qr.owner_handle,
    ts.test_key,
    ts.suite,
    ts.file_path,
    ts.canonical_name,
    ts.variant_key,
    ts.owner_team
FROM approval_requests ar
JOIN repositories r
  ON r.org_id = ar.org_id AND r.id = ar.repo_id
JOIN quarantine_records qr
  ON qr.org_id = ar.org_id AND qr.id = ar.quarantine_record_id
JOIN test_specs ts
  ON ts.org_id = ar.org_id AND ts.id = ar.test_spec_id
WHERE ar.org_id = $1
  AND (sqlc.narg('repo_id')::uuid IS NULL OR ar.repo_id = sqlc.narg('repo_id'))
  AND (sqlc.narg('quarantine_record_id')::uuid IS NULL OR ar.quarantine_record_id = sqlc.narg('quarantine_record_id'))
  AND (sqlc.narg('decision')::text IS NULL OR ar.decision = sqlc.narg('decision'))
  AND (sqlc.narg('request_type')::text IS NULL OR ar.request_type = sqlc.narg('request_type'))
ORDER BY
    CASE WHEN ar.decision = 'PENDING' THEN 0 ELSE 1 END ASC,
    ar.created_at DESC,
    ar.id DESC
LIMIT $2
OFFSET $3;

-- name: ListApprovalRequestsByRecord :many
SELECT
    ar.id,
    ar.org_id,
    ar.repo_id,
    r.github_full_name AS repo_github_full_name,
    ar.quarantine_record_id,
    ar.test_spec_id,
    ar.request_type,
    ar.proposed_by_actor,
    ar.proposed_by_actor_type,
    ar.recovery_cycle,
    ar.evidence_payload,
    ar.decision,
    ar.decided_by_user,
    ar.decision_surface,
    ar.decision_notes,
    ar.expires_at,
    ar.decided_at,
    ar.created_at,
    ar.updated_at,
    qr.status AS quarantine_status,
    qr.enforcement_mode,
    qr.reason_summary,
    qr.owner_handle,
    ts.test_key,
    ts.suite,
    ts.file_path,
    ts.canonical_name,
    ts.variant_key,
    ts.owner_team
FROM approval_requests ar
JOIN repositories r
  ON r.org_id = ar.org_id AND r.id = ar.repo_id
JOIN quarantine_records qr
  ON qr.org_id = ar.org_id AND qr.id = ar.quarantine_record_id
JOIN test_specs ts
  ON ts.org_id = ar.org_id AND ts.id = ar.test_spec_id
WHERE ar.org_id = $1 AND ar.quarantine_record_id = $2
ORDER BY ar.created_at DESC, ar.id DESC
LIMIT $3;

-- name: DecideApprovalRequest :one
UPDATE approval_requests
SET decision = $3,
    decided_by_user = $4,
    decision_surface = $5,
    decision_notes = $6,
    decided_at = now(),
    updated_at = now()
WHERE org_id = $1
  AND id = $2
  AND decision = 'PENDING'
RETURNING id, org_id, repo_id, quarantine_record_id, test_spec_id, request_type, proposed_by_actor, proposed_by_actor_type, recovery_cycle, evidence_payload, decision, decided_by_user, decision_surface, decision_notes, expires_at, decided_at, created_at, updated_at;

-- name: ResolvePendingApprovalByRecordAndType :exec
UPDATE approval_requests
SET decision = $4,
    decided_by_user = $5,
    decision_surface = $6,
    decision_notes = $7,
    decided_at = now(),
    updated_at = now()
WHERE org_id = $1
  AND quarantine_record_id = $2
  AND request_type = $3
  AND decision = 'PENDING';

-- name: ExpirePendingApprovalsByRecord :exec
UPDATE approval_requests
SET decision = 'EXPIRED',
    decision_surface = $3,
    decision_notes = $4,
    decided_at = now(),
    updated_at = now()
WHERE org_id = $1
  AND quarantine_record_id = $2
  AND decision = 'PENDING';

-- name: ExpireSupersededUnquarantineApprovals :exec
UPDATE approval_requests
SET decision = 'EXPIRED',
    decision_surface = 'system_ttl',
    decision_notes = 'Superseded by newer recovery_cycle unquarantine proposal',
    decided_at = now(),
    updated_at = now()
WHERE org_id = $1
  AND quarantine_record_id = $2
  AND request_type = 'UNQUARANTINE_PROPOSAL'
  AND decision = 'PENDING'
  AND recovery_cycle < $3;

-- name: ListOrphanedPendingApprovalsForOrg :many
SELECT
    ar.id AS approval_request_id,
    ar.quarantine_record_id,
    ar.test_spec_id,
    ar.request_type,
    ar.recovery_cycle AS approval_recovery_cycle
FROM approval_requests ar
JOIN quarantine_records qr
  ON qr.org_id = ar.org_id AND qr.id = ar.quarantine_record_id
WHERE ar.org_id = $1
  AND ar.decision = 'PENDING'
  AND (
      (ar.request_type = 'QUARANTINE_PROPOSAL' AND (qr.resolved_at IS NOT NULL OR qr.status <> 'PROPOSED_QUARANTINE'))
      OR (ar.request_type = 'UNQUARANTINE_PROPOSAL' AND (qr.resolved_at IS NOT NULL OR qr.status <> 'PROPOSED_UNQUARANTINE' OR qr.recovery_cycle <> ar.recovery_cycle))
  )
ORDER BY ar.created_at ASC
LIMIT 100;

-- name: ListExpiredPendingProposalApprovalsForOrg :many
SELECT
    ar.id AS approval_request_id,
    ar.repo_id,
    ar.quarantine_record_id,
    ar.test_spec_id,
    ar.expires_at,
    ts.file_path,
    ts.suite,
    ts.variant_key
FROM approval_requests ar
JOIN quarantine_records qr
  ON qr.org_id = ar.org_id AND qr.id = ar.quarantine_record_id
JOIN test_specs ts
  ON ts.org_id = ar.org_id AND ts.id = ar.test_spec_id
WHERE ar.org_id = $1
  AND ar.request_type = 'QUARANTINE_PROPOSAL'
  AND ar.decision = 'PENDING'
  AND ar.expires_at IS NOT NULL
  AND ar.expires_at <= $2
  AND qr.resolved_at IS NULL
  AND qr.status = 'PROPOSED_QUARANTINE'
ORDER BY ar.expires_at ASC
LIMIT 100;

-- name: CountPendingApprovalsByRepo :one
SELECT COUNT(*)::int AS pending_count
FROM approval_requests
WHERE org_id = $1
  AND repo_id = $2
  AND decision = 'PENDING'
  AND (expires_at IS NULL OR expires_at > now());

-- name: CountDistinctFailingPRsForSpecHash :one
SELECT COUNT(DISTINCT tr.pr_number)::int AS distinct_prs
FROM test_run_results trr
JOIN test_runs tr
  ON tr.org_id = trr.org_id AND tr.id = trr.test_run_id
WHERE trr.org_id = $1
  AND trr.test_spec_id = $2
  AND trr.effective_outcome = 'UNQUARANTINED_FAILURE'
  AND trr.structural_hash = $3
  AND trr.created_at >= $4
  AND tr.run_type = 'ci'
  AND tr.rerun_job_id IS NULL
  AND tr.pr_number IS NOT NULL
  AND tr.pr_number > 0;

-- name: ListRecentDistinctPRFailuresForSpecHash :many
SELECT
    sub.test_run_result_id,
    sub.test_run_id,
    sub.pr_number,
    sub.branch,
    sub.commit_sha,
    sub.error_type,
    sub.error_message,
    sub.stack_trace,
    sub.failed_locator,
    sub.created_at
FROM (
    SELECT DISTINCT ON (tr.pr_number)
        trr.id AS test_run_result_id,
        trr.test_run_id,
        tr.pr_number::int AS pr_number,
        tr.branch,
        tr.commit_sha,
        trr.error_type,
        trr.error_message,
        trr.stack_trace,
        trr.failed_locator,
        trr.created_at
    FROM test_run_results trr
    JOIN test_runs tr
      ON tr.org_id = trr.org_id AND tr.id = trr.test_run_id
    WHERE trr.org_id = $1
      AND trr.test_spec_id = $2
      AND trr.effective_outcome = 'UNQUARANTINED_FAILURE'
      AND trr.structural_hash = $3
      AND trr.created_at >= $4
      AND tr.run_type = 'ci'
      AND tr.rerun_job_id IS NULL
      AND tr.pr_number IS NOT NULL
      AND tr.pr_number > 0
    ORDER BY tr.pr_number, trr.created_at DESC
) sub
ORDER BY sub.created_at DESC
LIMIT $5;

-- name: GetProposalEvaluationContext :one
SELECT
    trr.id AS test_run_result_id,
    trr.org_id,
    trr.test_run_id,
    trr.test_spec_id,
    trr.effective_outcome,
    trr.structural_hash,
    trr.error_type,
    trr.error_message,
    trr.stack_trace,
    trr.failed_locator,
    trr.created_at AS result_created_at,
    tr.repo_id,
    tr.run_type,
    tr.pr_number,
    tr.branch,
    tr.commit_sha,
    ts.test_key,
    ts.suite,
    ts.file_path,
    ts.canonical_name,
    ts.variant_key,
    ts.current_state AS spec_current_state,
    ts.human_locked AS spec_human_locked,
    ts.repropose_cooldown_until AS spec_repropose_cooldown_until,
    r.github_full_name,
    r.default_branch,
    r.github_installation_id,
    ogi.github_account_login AS installation_account_login,
    ogi.allowed_repositories AS installation_allowed_repositories
FROM test_run_results trr
JOIN test_runs tr
  ON tr.org_id = trr.org_id AND tr.id = trr.test_run_id
JOIN test_specs ts
  ON ts.org_id = trr.org_id AND ts.id = trr.test_spec_id
JOIN repositories r
  ON r.org_id = ts.org_id AND r.id = ts.repo_id
LEFT JOIN org_github_installations ogi
  ON ogi.org_id = r.org_id AND ogi.github_installation_id = r.github_installation_id
WHERE trr.org_id = $1 AND trr.id = $2;
