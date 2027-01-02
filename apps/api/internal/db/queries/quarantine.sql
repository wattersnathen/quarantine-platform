-- name: UpsertTestSpec :one
INSERT INTO test_specs (
    org_id,
    repo_id,
    test_key,
    suite,
    file_path,
    describe_hierarchy,
    test_title,
    canonical_name,
    variant_key,
    owner_team,
    last_seen_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now())
ON CONFLICT (org_id, test_key) DO UPDATE
SET suite = EXCLUDED.suite,
    file_path = EXCLUDED.file_path,
    describe_hierarchy = EXCLUDED.describe_hierarchy,
    test_title = EXCLUDED.test_title,
    canonical_name = EXCLUDED.canonical_name,
    variant_key = EXCLUDED.variant_key,
    last_seen_at = now(),
    updated_at = now()
RETURNING id, org_id, repo_id, test_key, suite, file_path, canonical_name, variant_key, owner_team, current_state, last_seen_at, created_at, updated_at, describe_hierarchy, test_title, owner_source, last_seen_on_default_branch_at, human_locked, human_lock_reason, human_locked_by, human_locked_at, repropose_cooldown_until, last_human_override_reason, last_human_override_by, last_human_override_at;

-- name: TouchTestSpecDefaultBranchSeen :exec
UPDATE test_specs
SET last_seen_on_default_branch_at = now(),
    updated_at = now()
WHERE org_id = $1 AND id = $2;

-- name: GetTestSpecByIDForUpdate :one
SELECT id, org_id, repo_id, test_key, suite, file_path, canonical_name, variant_key, owner_team, current_state, last_seen_at, created_at, updated_at, describe_hierarchy, test_title, owner_source, last_seen_on_default_branch_at, human_locked, human_lock_reason, human_locked_by, human_locked_at, repropose_cooldown_until, last_human_override_reason, last_human_override_by, last_human_override_at
FROM test_specs
WHERE org_id = $1 AND id = $2
FOR UPDATE;

-- name: GetTestSpecByKey :one
SELECT id, org_id, repo_id, test_key, suite, file_path, canonical_name, variant_key, owner_team, current_state, last_seen_at, created_at, updated_at, describe_hierarchy, test_title, owner_source, last_seen_on_default_branch_at, human_locked, human_lock_reason, human_locked_by, human_locked_at, repropose_cooldown_until, last_human_override_reason, last_human_override_by, last_human_override_at
FROM test_specs
WHERE org_id = $1 AND test_key = $2;

-- name: UpdateTestSpecState :one
UPDATE test_specs
SET current_state = $3,
    updated_at = now()
WHERE org_id = $1 AND id = $2
RETURNING id, org_id, repo_id, test_key, suite, file_path, canonical_name, variant_key, owner_team, current_state, last_seen_at, created_at, updated_at, describe_hierarchy, test_title, owner_source, last_seen_on_default_branch_at, human_locked, human_lock_reason, human_locked_by, human_locked_at, repropose_cooldown_until, last_human_override_reason, last_human_override_by, last_human_override_at;

-- name: CreateQuarantineRecord :one
INSERT INTO quarantine_records (
    org_id,
    test_spec_id,
    status,
    enforcement_mode,
    reason_summary,
    owner_handle,
    created_by_actor,
    approved_by_user,
    sla_due_at,
    quarantined_at,
    resolved_at,
    owner_source,
    autonomy_origin,
    llm_usage_event_id
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
RETURNING *;

-- name: GetActiveQuarantineBySpecID :one
SELECT *
FROM quarantine_records
WHERE org_id = $1 AND test_spec_id = $2 AND resolved_at IS NULL;

-- name: LockRepositoryForUpdate :one
-- Uses FOR NO KEY UPDATE so concurrent repo budget checks & rename migrations serialize
-- cleanly against one another without conflicting with PostgreSQL's implicit FOR KEY SHARE
-- locks acquired by FK inserts into test_runs / rerun_jobs / analytics_daily_repo_metrics.
SELECT id
FROM repositories
WHERE org_id = $1 AND id = $2
FOR NO KEY UPDATE;

-- name: GetTestSpecRepoByID :one
SELECT id, repo_id
FROM test_specs
WHERE org_id = $1 AND id = $2;

-- name: GetQuarantineRecordMetaByID :one
SELECT qr.id, qr.test_spec_id, ts.repo_id
FROM quarantine_records qr
JOIN test_specs ts
  ON ts.org_id = qr.org_id AND ts.id = qr.test_spec_id
WHERE qr.org_id = $1 AND qr.id = $2;

-- name: GetQuarantineRecordByIDForUpdate :one
SELECT *
FROM quarantine_records
WHERE org_id = $1 AND id = $2
FOR UPDATE;

-- name: GetQuarantineDetailByID :one
SELECT
    qr.id,
    qr.org_id,
    qr.test_spec_id,
    qr.status,
    qr.enforcement_mode,
    qr.reason_summary,
    qr.owner_handle,
    qr.owner_source,
    qr.created_by_actor,
    qr.approved_by_user,
    qr.masked_ci_hits,
    qr.sla_due_at,
    qr.sla_notified_tier,
    qr.sla_last_notified_at,
    qr.quarantined_at,
    qr.resolved_at,
    qr.last_confirmed_at,
    qr.consecutive_passes,
    qr.recovery_cycle,
    qr.fix_pr_url,
    qr.autonomy_origin,
    qr.reverted_by_user,
    qr.reverted_at,
    qr.revert_reason,
    qr.created_at,
    qr.updated_at,
    ts.repo_id,
    ts.test_key,
    ts.suite,
    ts.file_path,
    ts.canonical_name,
    ts.variant_key,
    ts.owner_team,
    ts.current_state AS spec_current_state
FROM quarantine_records qr
JOIN test_specs ts
  ON ts.org_id = qr.org_id AND ts.id = qr.test_spec_id
WHERE qr.org_id = $1 AND qr.id = $2;

-- name: ListQuarantines :many
SELECT
    qr.id,
    qr.org_id,
    qr.test_spec_id,
    qr.status,
    qr.enforcement_mode,
    qr.reason_summary,
    qr.owner_handle,
    qr.owner_source,
    qr.created_by_actor,
    qr.approved_by_user,
    qr.masked_ci_hits,
    qr.sla_due_at,
    qr.sla_notified_tier,
    qr.sla_last_notified_at,
    qr.quarantined_at,
    qr.resolved_at,
    qr.last_confirmed_at,
    qr.consecutive_passes,
    qr.recovery_cycle,
    qr.fix_pr_url,
    qr.autonomy_origin,
    qr.reverted_by_user,
    qr.reverted_at,
    qr.revert_reason,
    qr.created_at,
    qr.updated_at,
    ts.repo_id,
    ts.test_key,
    ts.suite,
    ts.file_path,
    ts.canonical_name,
    ts.variant_key,
    ts.owner_team,
    ts.current_state AS spec_current_state
FROM quarantine_records qr
JOIN test_specs ts
  ON ts.org_id = qr.org_id AND ts.id = qr.test_spec_id
WHERE qr.org_id = $1
  AND (sqlc.narg('repo_id')::uuid IS NULL OR ts.repo_id = sqlc.narg('repo_id'))
  AND (sqlc.narg('status')::text IS NULL OR qr.status = sqlc.narg('status'))
  AND (NOT sqlc.arg('active_only')::boolean OR qr.resolved_at IS NULL)
ORDER BY
    CASE WHEN qr.status = 'DRIFT_DETECTED' THEN 0 ELSE 1 END ASC,
    qr.updated_at DESC;

-- name: UpdateQuarantineRecordTransition :one
UPDATE quarantine_records
SET status = $3,
    enforcement_mode = $4,
    reason_summary = $5,
    owner_handle = $6,
    approved_by_user = $7,
    sla_due_at = $8,
    quarantined_at = $9,
    resolved_at = $10,
    recovery_cycle = $11,
    owner_source = $12,
    fix_pr_url = $13,
    updated_at = now()
WHERE org_id = $1 AND id = $2
RETURNING *;

-- name: IncrementQuarantineMaskedCIHits :exec
UPDATE quarantine_records
SET masked_ci_hits = masked_ci_hits + 1,
    last_confirmed_at = now(),
    consecutive_passes = 0,
    updated_at = now()
WHERE org_id = $1 AND id = $2;

-- name: TouchQuarantineHeartbeat :exec
UPDATE quarantine_records
SET last_confirmed_at = now(),
    consecutive_passes = 0,
    updated_at = now()
WHERE org_id = $1 AND id = $2;

-- name: IncrementQuarantineConsecutivePasses :one
UPDATE quarantine_records
SET consecutive_passes = consecutive_passes + 1,
    updated_at = now()
WHERE org_id = $1 AND id = $2
RETURNING consecutive_passes;

-- name: ResetQuarantineConsecutivePasses :exec
UPDATE quarantine_records
SET consecutive_passes = 0,
    updated_at = now()
WHERE org_id = $1 AND id = $2;

-- name: CountActiveQuarantinesByRepo :one
SELECT COUNT(*)::int
FROM quarantine_records qr
JOIN test_specs ts
  ON ts.org_id = qr.org_id AND ts.id = qr.test_spec_id
WHERE qr.org_id = $1
  AND ts.repo_id = $2
  AND qr.resolved_at IS NULL
  AND qr.status IN ('QUARANTINED', 'DRIFT_DETECTED', 'DIAGNOSING', 'CANDIDATE_RECOVERY', 'PROPOSED_UNQUARANTINE');

-- name: ListRepoQuarantineManifest :many
SELECT
    qr.id AS quarantine_record_id,
    ts.id AS test_spec_id,
    ts.test_key,
    ts.suite,
    ts.file_path,
    ts.describe_hierarchy,
    ts.test_title,
    ts.canonical_name,
    ts.variant_key,
    ts.current_state,
    qr.enforcement_mode,
    qr.updated_at
FROM test_specs ts
JOIN quarantine_records qr
  ON qr.org_id = ts.org_id
 AND qr.test_spec_id = ts.id
 AND qr.resolved_at IS NULL
WHERE ts.org_id = $1
  AND ts.repo_id = $2
  AND ts.current_state IN (
      'QUARANTINED',
      'DRIFT_DETECTED',
      'DIAGNOSING',
      'CANDIDATE_RECOVERY',
      'PROPOSED_UNQUARANTINE'
  )
  AND (sqlc.narg('enforcement_mode')::text IS NULL OR qr.enforcement_mode = sqlc.narg('enforcement_mode'))
ORDER BY ts.test_key ASC;

-- name: UpsertFailureSignature :one
INSERT INTO failure_signatures (
    org_id,
    quarantine_record_id,
    structural_hash,
    error_type,
    normalized_message,
    stack_anchor,
    failed_locator,
    is_primary,
    rules_revision,
    valid_revisions,
    raw_evidence
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, ARRAY[$9::text], $10)
ON CONFLICT (org_id, quarantine_record_id, structural_hash) DO UPDATE
SET is_primary = failure_signatures.is_primary OR EXCLUDED.is_primary,
    valid_revisions = CASE
        WHEN $9::text = ANY(failure_signatures.valid_revisions) THEN failure_signatures.valid_revisions
        ELSE array_append(failure_signatures.valid_revisions, $9::text)
    END,
    raw_evidence = COALESCE(failure_signatures.raw_evidence, EXCLUDED.raw_evidence)
RETURNING id, org_id, quarantine_record_id, structural_hash, error_type, normalized_message, stack_anchor, failed_locator, is_primary, rules_revision, valid_revisions, raw_evidence, created_at;

-- name: ListFailureSignaturesByRecord :many
SELECT id, org_id, quarantine_record_id, structural_hash, error_type, normalized_message, stack_anchor, failed_locator, is_primary, rules_revision, valid_revisions, raw_evidence, created_at
FROM failure_signatures
WHERE org_id = $1 AND quarantine_record_id = $2
ORDER BY is_primary DESC, created_at ASC;

-- name: HasMatchingFailureSignature :one
SELECT EXISTS (
    SELECT 1
    FROM failure_signatures
    WHERE org_id = $1
      AND quarantine_record_id = $2
      AND structural_hash = $3
)::boolean AS matched;

-- name: HasMatchingFailureSignatureForRevision :one
SELECT EXISTS (
    SELECT 1
    FROM failure_signatures
    WHERE org_id = $1
      AND quarantine_record_id = $2
      AND structural_hash = $3
      AND $4::text = ANY(valid_revisions)
)::boolean AS matched;

-- name: HasMatchingLegacyFailureSignature :one
SELECT EXISTS (
    SELECT 1
    FROM failure_signatures
    WHERE org_id = $1
      AND quarantine_record_id = $2
      AND structural_hash = $3
      AND '' = ANY(valid_revisions)
)::boolean AS matched;

-- name: AddFailureSignatureValidRevision :exec
UPDATE failure_signatures
SET valid_revisions = array_append(valid_revisions, $3::text)
WHERE org_id = $1
  AND id = $2
  AND NOT ($3::text = ANY(valid_revisions));

-- name: ListActiveQuarantineSpecsForRepoOrdered :many
SELECT
    qr.id AS quarantine_record_id,
    ts.id AS test_spec_id,
    ts.suite,
    ts.file_path,
    ts.canonical_name,
    ts.variant_key
FROM quarantine_records qr
JOIN test_specs ts
  ON ts.org_id = qr.org_id AND ts.id = qr.test_spec_id
WHERE qr.org_id = $1
  AND ts.repo_id = $2
  AND qr.resolved_at IS NULL
  AND qr.status IN (
      'PROPOSED_QUARANTINE',
      'QUARANTINED',
      'DRIFT_DETECTED',
      'DIAGNOSING',
      'CANDIDATE_RECOVERY',
      'PROPOSED_UNQUARANTINE'
  )
ORDER BY ts.id ASC, qr.id ASC;

-- name: ListDistinctRecentResultsBySpecAndHash :many
SELECT error_type, error_message, stack_trace, failed_locator
FROM (
    SELECT DISTINCT ON (error_type, error_message, stack_trace, failed_locator)
        error_type,
        error_message,
        stack_trace,
        failed_locator,
        created_at
    FROM test_run_results
    WHERE org_id = $1
      AND test_spec_id = $2
      AND structural_hash = $3
    ORDER BY error_type, error_message, stack_trace, failed_locator, created_at DESC
) sub
ORDER BY created_at DESC
LIMIT $4;

-- name: ListDistinctRecentResultsByWildcardSpecAndHash :many
SELECT error_type, error_message, stack_trace, failed_locator
FROM (
    SELECT DISTINCT ON (trr.error_type, trr.error_message, trr.stack_trace, trr.failed_locator)
        trr.error_type,
        trr.error_message,
        trr.stack_trace,
        trr.failed_locator,
        trr.created_at
    FROM test_run_results trr
    JOIN test_specs ts
      ON ts.org_id = trr.org_id AND ts.id = trr.test_spec_id
    WHERE trr.org_id = $1
      AND ts.repo_id = $2
      AND ts.suite = $3
      AND ts.file_path = $4
      AND ts.canonical_name = $5
      AND trr.structural_hash = $6
    ORDER BY trr.error_type, trr.error_message, trr.stack_trace, trr.failed_locator, trr.created_at DESC
) sub
ORDER BY created_at DESC
LIMIT $7;

-- name: CreateTestRun :one
INSERT INTO test_runs (
    org_id,
    repo_id,
    run_type,
    github_run_id,
    branch,
    commit_sha,
    pr_number,
    manifest_version,
    ci_verdict,
    resolved_policy,
    rerun_job_id,
    rerun_execution_key,
    shadow_mode,
    shadow_verdict
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
RETURNING id, org_id, repo_id, run_type, github_run_id, branch, commit_sha, pr_number, manifest_version, ci_verdict, resolved_policy, created_at, rerun_job_id, rerun_execution_key, shadow_mode, shadow_verdict;

-- name: GetTestRunByID :one
SELECT id, org_id, repo_id, run_type, github_run_id, branch, commit_sha, pr_number, manifest_version, ci_verdict, resolved_policy, created_at, rerun_job_id, rerun_execution_key, shadow_mode, shadow_verdict
FROM test_runs
WHERE org_id = $1 AND id = $2;

-- name: CreateTestRunResult :one
INSERT INTO test_run_results (
    org_id,
    test_run_id,
    test_spec_id,
    raw_outcome,
    effective_outcome,
    structural_hash,
    error_type,
    error_message,
    stack_trace,
    failed_locator,
    artifact_urls,
    diagnostic_context,
    duration_ms,
    retry_count,
    shadow_would_skip
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
RETURNING *;

-- name: ListTestRunResultsByRun :many
SELECT *
FROM test_run_results
WHERE org_id = $1 AND test_run_id = $2
ORDER BY created_at ASC;

-- name: InsertDomainEvent :one
INSERT INTO domain_events (
    org_id,
    event_type,
    aggregate_id,
    actor_id,
    actor_type,
    payload
)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING seq, org_id, event_id, event_type, aggregate_id, actor_id, actor_type, payload, occurred_at;

-- name: ListDomainEventsByAggregate :many
SELECT seq, org_id, event_id, event_type, aggregate_id, actor_id, actor_type, payload, occurred_at
FROM domain_events
WHERE org_id = $1 AND aggregate_id = $2
ORDER BY seq DESC
LIMIT $3;

-- name: InsertManifestSnapshotIfAbsent :exec
INSERT INTO quarantine_manifest_snapshots (
    org_id,
    repo_id,
    manifest_version,
    spec_keys
)
VALUES ($1, $2, $3, $4)
ON CONFLICT (org_id, repo_id, manifest_version) DO NOTHING;

-- name: GetManifestSnapshotByVersion :one
SELECT id, org_id, repo_id, manifest_version, spec_keys, created_at
FROM quarantine_manifest_snapshots
WHERE org_id = $1 AND repo_id = $2 AND manifest_version = $3;

-- name: ListTestSpecs :many
SELECT
    ts.id,
    ts.org_id,
    ts.repo_id,
    r.github_full_name AS repo_github_full_name,
    ts.test_key,
    ts.suite,
    ts.file_path,
    ts.describe_hierarchy,
    ts.test_title,
    ts.canonical_name,
    ts.variant_key,
    ts.owner_team,
    ts.owner_source,
    ts.current_state,
    ts.last_seen_at,
    ts.last_seen_on_default_branch_at,
    ts.human_locked,
    ts.human_lock_reason,
    ts.human_locked_by,
    ts.human_locked_at,
    ts.repropose_cooldown_until,
    ts.last_human_override_reason,
    ts.last_human_override_by,
    ts.last_human_override_at,
    ts.created_at,
    ts.updated_at,
    qr.id AS active_quarantine_id,
    qr.enforcement_mode AS active_enforcement_mode,
    qr.masked_ci_hits AS active_masked_ci_hits,
    qr.sla_due_at AS active_sla_due_at,
    lr.raw_outcome AS latest_raw_outcome,
    lr.effective_outcome AS latest_effective_outcome,
    lr.created_at AS latest_run_at
FROM test_specs ts
JOIN repositories r
  ON r.org_id = ts.org_id AND r.id = ts.repo_id
LEFT JOIN quarantine_records qr
  ON qr.org_id = ts.org_id AND qr.test_spec_id = ts.id AND qr.resolved_at IS NULL
LEFT JOIN test_run_results lr
  ON lr.org_id = ts.org_id
 AND lr.id = (
    SELECT trr.id
    FROM test_run_results trr
    WHERE trr.org_id = ts.org_id AND trr.test_spec_id = ts.id
    ORDER BY trr.created_at DESC
    LIMIT 1
 )
WHERE ts.org_id = $1
  AND (sqlc.narg('repo_id')::uuid IS NULL OR ts.repo_id = sqlc.narg('repo_id'))
  AND (sqlc.narg('state')::text IS NULL OR ts.current_state = sqlc.narg('state'))
  AND (
    sqlc.narg('search')::text IS NULL
    OR ts.canonical_name ILIKE '%' || sqlc.narg('search') || '%' ESCAPE '\'
    OR ts.file_path ILIKE '%' || sqlc.narg('search') || '%' ESCAPE '\'
    OR ts.suite ILIKE '%' || sqlc.narg('search') || '%' ESCAPE '\'
  )
ORDER BY
    CASE WHEN ts.current_state = 'DRIFT_DETECTED' THEN 0 ELSE 1 END ASC,
    ts.last_seen_at DESC,
    ts.id DESC
LIMIT $2
OFFSET $3;

-- name: GetTestSpecDetailByID :one
SELECT
    ts.id,
    ts.org_id,
    ts.repo_id,
    r.github_full_name AS repo_github_full_name,
    ts.test_key,
    ts.suite,
    ts.file_path,
    ts.describe_hierarchy,
    ts.test_title,
    ts.canonical_name,
    ts.variant_key,
    ts.owner_team,
    ts.owner_source,
    ts.current_state,
    ts.last_seen_at,
    ts.last_seen_on_default_branch_at,
    ts.human_locked,
    ts.human_lock_reason,
    ts.human_locked_by,
    ts.human_locked_at,
    ts.repropose_cooldown_until,
    ts.last_human_override_reason,
    ts.last_human_override_by,
    ts.last_human_override_at,
    ts.created_at,
    ts.updated_at
FROM test_specs ts
JOIN repositories r
  ON r.org_id = ts.org_id AND r.id = ts.repo_id
WHERE ts.org_id = $1 AND ts.id = $2;

-- name: ListQuarantinesBySpecID :many
SELECT
    qr.id,
    qr.org_id,
    qr.test_spec_id,
    qr.status,
    qr.enforcement_mode,
    qr.reason_summary,
    qr.owner_handle,
    qr.owner_source,
    qr.created_by_actor,
    qr.approved_by_user,
    qr.masked_ci_hits,
    qr.sla_due_at,
    qr.sla_notified_tier,
    qr.sla_last_notified_at,
    qr.quarantined_at,
    qr.resolved_at,
    qr.last_confirmed_at,
    qr.consecutive_passes,
    qr.recovery_cycle,
    qr.fix_pr_url,
    qr.autonomy_origin,
    qr.reverted_by_user,
    qr.reverted_at,
    qr.revert_reason,
    qr.created_at,
    qr.updated_at,
    ts.repo_id,
    ts.test_key,
    ts.suite,
    ts.file_path,
    ts.canonical_name,
    ts.variant_key,
    ts.owner_team,
    ts.current_state AS spec_current_state
FROM quarantine_records qr
JOIN test_specs ts
  ON ts.org_id = qr.org_id AND ts.id = qr.test_spec_id
WHERE qr.org_id = $1 AND qr.test_spec_id = $2
ORDER BY qr.created_at DESC;

-- name: ListRecentResultsBySpecID :many
SELECT
    trr.id,
    trr.test_run_id,
    trr.test_spec_id,
    trr.raw_outcome,
    trr.effective_outcome,
    trr.structural_hash,
    trr.error_type,
    trr.error_message,
    trr.stack_trace,
    trr.failed_locator,
    trr.artifact_urls,
    trr.diagnostic_context,
    trr.duration_ms,
    trr.retry_count,
    trr.created_at,
    tr.run_type,
    tr.github_run_id,
    tr.branch,
    tr.commit_sha,
    tr.pr_number,
    tr.ci_verdict
FROM test_run_results trr
JOIN test_runs tr
  ON tr.org_id = trr.org_id AND tr.id = trr.test_run_id
WHERE trr.org_id = $1 AND trr.test_spec_id = $2
ORDER BY trr.created_at DESC
LIMIT $3;

-- name: ListRecentResultsByWildcardSpec :many
SELECT
    trr.id,
    trr.test_run_id,
    trr.test_spec_id,
    trr.raw_outcome,
    trr.effective_outcome,
    trr.structural_hash,
    trr.error_type,
    trr.error_message,
    trr.stack_trace,
    trr.failed_locator,
    trr.artifact_urls,
    trr.diagnostic_context,
    trr.duration_ms,
    trr.retry_count,
    trr.created_at,
    tr.run_type,
    tr.github_run_id,
    tr.branch,
    tr.commit_sha,
    tr.pr_number,
    tr.ci_verdict
FROM test_run_results trr
JOIN test_runs tr
  ON tr.org_id = trr.org_id AND tr.id = trr.test_run_id
JOIN test_specs ts
  ON ts.org_id = trr.org_id AND ts.id = trr.test_spec_id
WHERE trr.org_id = $1
  AND ts.repo_id = $2
  AND ts.suite = $3
  AND ts.file_path = $4
  AND ts.canonical_name = $5
ORDER BY trr.created_at DESC
LIMIT $6;

-- name: ListFlakeRadarSpecs :many
SELECT
    ts.id,
    ts.org_id,
    ts.repo_id,
    r.github_full_name AS repo_github_full_name,
    ts.test_key,
    ts.suite,
    ts.file_path,
    ts.canonical_name,
    ts.variant_key,
    ts.owner_team,
    ts.current_state,
    ts.human_locked,
    ts.repropose_cooldown_until,
    ts.last_seen_at,
    COUNT(trr.id)::int AS total_runs,
    COUNT(trr.id) FILTER (WHERE trr.raw_outcome IN ('failed', 'timed_out', 'interrupted'))::int AS failed_runs,
    COUNT(trr.id) FILTER (WHERE trr.raw_outcome = 'flaky' OR (trr.raw_outcome = 'passed' AND trr.retry_count > 0))::int AS flaky_passes,
    COALESCE(SUM(trr.retry_count), 0)::bigint AS total_retries,
    COUNT(DISTINCT tr.pr_number) FILTER (
        WHERE (trr.raw_outcome IN ('failed', 'timed_out', 'interrupted', 'flaky') OR (trr.raw_outcome = 'passed' AND trr.retry_count > 0))
          AND tr.pr_number IS NOT NULL
          AND tr.pr_number > 0
    )::int AS distinct_failing_prs,
    lt.created_at AS last_failed_at,
    COALESCE(lf.error_type, '')::text AS latest_error_type,
    COALESCE(lf.error_message, '')::text AS latest_error_message
FROM test_specs ts
JOIN repositories r
  ON r.org_id = ts.org_id AND r.id = ts.repo_id
JOIN test_run_results trr
  ON trr.org_id = ts.org_id AND trr.test_spec_id = ts.id
JOIN test_runs tr
  ON tr.org_id = trr.org_id AND tr.id = trr.test_run_id
LEFT JOIN LATERAL (
    SELECT trr2.created_at
    FROM test_run_results trr2
    JOIN test_runs tr2
      ON tr2.org_id = trr2.org_id AND tr2.id = trr2.test_run_id
    WHERE trr2.org_id = ts.org_id
      AND trr2.test_spec_id = ts.id
      AND trr2.created_at >= $2
      AND tr2.run_type = 'ci'
      AND tr2.rerun_job_id IS NULL
      AND trr2.effective_outcome NOT IN ('QUARANTINED_KNOWN', 'QUARANTINED_DRIFT', 'SKIPPED_BY_MANIFEST')
      AND (trr2.raw_outcome IN ('failed', 'timed_out', 'interrupted', 'flaky') OR (trr2.raw_outcome = 'passed' AND trr2.retry_count > 0))
    ORDER BY trr2.created_at DESC
    LIMIT 1
) lt ON true
LEFT JOIN LATERAL (
    SELECT trr3.error_type, trr3.error_message
    FROM test_run_results trr3
    JOIN test_runs tr3
      ON tr3.org_id = trr3.org_id AND tr3.id = trr3.test_run_id
    WHERE trr3.org_id = ts.org_id
      AND trr3.test_spec_id = ts.id
      AND trr3.created_at >= $2
      AND tr3.run_type = 'ci'
      AND tr3.rerun_job_id IS NULL
      AND trr3.effective_outcome NOT IN ('QUARANTINED_KNOWN', 'QUARANTINED_DRIFT', 'SKIPPED_BY_MANIFEST')
      AND (trr3.error_type <> '' OR trr3.error_message <> '')
    ORDER BY trr3.created_at DESC
    LIMIT 1
) lf ON true
WHERE ts.org_id = $1
  AND ts.current_state = 'HEALTHY'
  AND NOT EXISTS (
      SELECT 1
      FROM test_specs w
      WHERE w.org_id = ts.org_id
        AND w.repo_id = ts.repo_id
        AND w.suite = ts.suite
        AND w.file_path = ts.file_path
        AND w.canonical_name = ts.canonical_name
        AND w.variant_key = '*'
        AND w.current_state NOT IN ('HEALTHY', 'RETIRED')
  )
  AND trr.created_at >= $2
  AND tr.run_type = 'ci'
  AND tr.rerun_job_id IS NULL
  AND trr.effective_outcome NOT IN ('QUARANTINED_KNOWN', 'QUARANTINED_DRIFT', 'SKIPPED_BY_MANIFEST')
  AND (sqlc.narg('repo_id')::uuid IS NULL OR ts.repo_id = sqlc.narg('repo_id'))
GROUP BY ts.id, r.github_full_name, lf.error_type, lf.error_message, lt.created_at
HAVING COUNT(trr.id) FILTER (
    WHERE trr.raw_outcome IN ('failed', 'timed_out', 'interrupted', 'flaky')
       OR (trr.raw_outcome = 'passed' AND trr.retry_count > 0)
) > 0
ORDER BY
    distinct_failing_prs DESC,
    (COUNT(trr.id) FILTER (WHERE trr.raw_outcome IN ('failed', 'timed_out', 'interrupted', 'flaky') OR (trr.raw_outcome = 'passed' AND trr.retry_count > 0))) DESC,
    total_retries DESC,
    last_failed_at DESC NULLS LAST,
    ts.id DESC
LIMIT $3;
