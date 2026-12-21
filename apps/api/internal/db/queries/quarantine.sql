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
RETURNING id, org_id, repo_id, test_key, suite, file_path, canonical_name, variant_key, owner_team, current_state, last_seen_at, created_at, updated_at, describe_hierarchy, test_title;

-- name: GetTestSpecByIDForUpdate :one
SELECT id, org_id, repo_id, test_key, suite, file_path, canonical_name, variant_key, owner_team, current_state, last_seen_at, created_at, updated_at, describe_hierarchy, test_title
FROM test_specs
WHERE org_id = $1 AND id = $2
FOR UPDATE;

-- name: GetTestSpecByKey :one
SELECT id, org_id, repo_id, test_key, suite, file_path, canonical_name, variant_key, owner_team, current_state, last_seen_at, created_at, updated_at, describe_hierarchy, test_title
FROM test_specs
WHERE org_id = $1 AND test_key = $2;

-- name: UpdateTestSpecState :one
UPDATE test_specs
SET current_state = $3,
    updated_at = now()
WHERE org_id = $1 AND id = $2
RETURNING id, org_id, repo_id, test_key, suite, file_path, canonical_name, variant_key, owner_team, current_state, last_seen_at, created_at, updated_at, describe_hierarchy, test_title;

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
    resolved_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
RETURNING id, org_id, test_spec_id, status, enforcement_mode, reason_summary, owner_handle, created_by_actor, approved_by_user, masked_ci_hits, sla_due_at, quarantined_at, resolved_at, created_at, updated_at;

-- name: GetActiveQuarantineBySpecID :one
SELECT id, org_id, test_spec_id, status, enforcement_mode, reason_summary, owner_handle, created_by_actor, approved_by_user, masked_ci_hits, sla_due_at, quarantined_at, resolved_at, created_at, updated_at
FROM quarantine_records
WHERE org_id = $1 AND test_spec_id = $2 AND resolved_at IS NULL;

-- name: LockRepositoryForUpdate :one
SELECT id
FROM repositories
WHERE org_id = $1 AND id = $2
FOR UPDATE;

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
SELECT id, org_id, test_spec_id, status, enforcement_mode, reason_summary, owner_handle, created_by_actor, approved_by_user, masked_ci_hits, sla_due_at, quarantined_at, resolved_at, created_at, updated_at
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
    qr.created_by_actor,
    qr.approved_by_user,
    qr.masked_ci_hits,
    qr.sla_due_at,
    qr.quarantined_at,
    qr.resolved_at,
    qr.created_at,
    qr.updated_at,
    ts.repo_id,
    ts.test_key,
    ts.suite,
    ts.file_path,
    ts.canonical_name,
    ts.variant_key,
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
    qr.created_by_actor,
    qr.approved_by_user,
    qr.masked_ci_hits,
    qr.sla_due_at,
    qr.quarantined_at,
    qr.resolved_at,
    qr.created_at,
    qr.updated_at,
    ts.repo_id,
    ts.test_key,
    ts.suite,
    ts.file_path,
    ts.canonical_name,
    ts.variant_key,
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
    updated_at = now()
WHERE org_id = $1 AND id = $2
RETURNING id, org_id, test_spec_id, status, enforcement_mode, reason_summary, owner_handle, created_by_actor, approved_by_user, masked_ci_hits, sla_due_at, quarantined_at, resolved_at, created_at, updated_at;

-- name: IncrementQuarantineMaskedCIHits :exec
UPDATE quarantine_records
SET masked_ci_hits = masked_ci_hits + 1,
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
    is_primary
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT (org_id, quarantine_record_id, structural_hash) DO UPDATE
SET is_primary = failure_signatures.is_primary OR EXCLUDED.is_primary
RETURNING id, org_id, quarantine_record_id, structural_hash, error_type, normalized_message, stack_anchor, failed_locator, is_primary, created_at;

-- name: ListFailureSignaturesByRecord :many
SELECT id, org_id, quarantine_record_id, structural_hash, error_type, normalized_message, stack_anchor, failed_locator, is_primary, created_at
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
    resolved_policy
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
RETURNING id, org_id, repo_id, run_type, github_run_id, branch, commit_sha, pr_number, manifest_version, ci_verdict, resolved_policy, created_at;

-- name: GetTestRunByID :one
SELECT id, org_id, repo_id, run_type, github_run_id, branch, commit_sha, pr_number, manifest_version, ci_verdict, resolved_policy, created_at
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
    retry_count
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
RETURNING id, org_id, test_run_id, test_spec_id, raw_outcome, effective_outcome, structural_hash, error_type, error_message, stack_trace, failed_locator, artifact_urls, diagnostic_context, duration_ms, retry_count, created_at;

-- name: ListTestRunResultsByRun :many
SELECT id, org_id, test_run_id, test_spec_id, raw_outcome, effective_outcome, structural_hash, error_type, error_message, stack_trace, failed_locator, artifact_urls, diagnostic_context, duration_ms, retry_count, created_at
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
