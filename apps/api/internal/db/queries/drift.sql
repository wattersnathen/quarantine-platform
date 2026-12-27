-- name: UpdateFailureSignatureEmbedding :exec
UPDATE failure_signatures
SET embedding_1536 = $3,
    embedding_model = $4
WHERE org_id = $1 AND id = $2;

-- name: ListFailureSignaturesForDriftByRecord :many
SELECT
    id,
    org_id,
    quarantine_record_id,
    structural_hash,
    error_type,
    normalized_message,
    stack_anchor,
    failed_locator,
    embedding_model,
    (embedding_1536 IS NOT NULL)::boolean AS has_embedding,
    is_primary,
    created_at
FROM failure_signatures
WHERE org_id = $1 AND quarantine_record_id = $2
ORDER BY is_primary DESC, created_at ASC;

-- name: FindSimilarFailureSignatures :many
-- Uses a MATERIALIZED CTE filtered strictly by (org_id, quarantine_record_id, embedding_model)
-- via the tenant-leading B-tree index so per-record similarity ranking is always 100% exact
-- and never suffers recall loss from global approximate HNSW post-filtering across tenants.
WITH record_sigs AS MATERIALIZED (
    SELECT
        id,
        structural_hash,
        error_type,
        normalized_message,
        stack_anchor,
        failed_locator,
        is_primary,
        embedding_1536
    FROM failure_signatures
    WHERE org_id = $1
      AND quarantine_record_id = $2
      AND embedding_1536 IS NOT NULL
      AND embedding_model = $4
)
SELECT
    id,
    structural_hash,
    error_type,
    normalized_message,
    stack_anchor,
    failed_locator,
    is_primary,
    (1.0 - (embedding_1536 <=> $3))::double precision AS cosine_similarity
FROM record_sigs
ORDER BY embedding_1536 <=> $3 ASC
LIMIT $5;

-- name: GetTestRunResultForDrift :one
SELECT
    trr.id,
    trr.org_id,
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
    tr.repo_id,
    tr.run_type,
    tr.github_run_id,
    tr.branch,
    tr.commit_sha,
    tr.pr_number,
    ts.suite AS result_suite,
    ts.file_path AS result_file_path,
    ts.canonical_name AS result_canonical_name,
    ts.variant_key AS result_variant_key
FROM test_run_results trr
JOIN test_runs tr
  ON tr.org_id = trr.org_id AND tr.id = trr.test_run_id
JOIN test_specs ts
  ON ts.org_id = trr.org_id AND ts.id = trr.test_spec_id
WHERE trr.org_id = $1 AND trr.id = $2;

-- name: CreateDriftIncident :one
INSERT INTO drift_incidents (
    org_id,
    repo_id,
    quarantine_record_id,
    test_spec_id,
    trigger_result_id,
    observed_hash,
    observed_error_type,
    observed_normalized_message,
    observed_stack_anchor,
    observed_failed_locator,
    closest_signature_id,
    vector_similarity,
    embedding_model,
    judge_model,
    llm_verdict,
    confidence,
    explanation,
    diagnosis_status,
    assigned_actor,
    resolution_action,
    resolution_notes,
    fix_pr_url,
    resolved_by_actor,
    resolved_at
)
VALUES (
    $1, $2, $3, $4, $5,
    $6, $7, $8, $9, $10,
    $11, $12, $13, $14, $15,
    $16, $17, $18, $19, $20,
    $21, $22, $23, $24
)
RETURNING id, org_id, repo_id, quarantine_record_id, test_spec_id, trigger_result_id, observed_hash, observed_error_type, observed_normalized_message, observed_stack_anchor, observed_failed_locator, closest_signature_id, vector_similarity, embedding_model, judge_model, llm_verdict, confidence, explanation, diagnosis_status, assigned_actor, resolution_action, resolution_notes, fix_pr_url, resolved_by_actor, resolved_at, created_at, updated_at;

-- name: GetDriftIncidentByTriggerResultID :one
SELECT id, org_id, repo_id, quarantine_record_id, test_spec_id, trigger_result_id, observed_hash, observed_error_type, observed_normalized_message, observed_stack_anchor, observed_failed_locator, closest_signature_id, vector_similarity, embedding_model, judge_model, llm_verdict, confidence, explanation, diagnosis_status, assigned_actor, resolution_action, resolution_notes, fix_pr_url, resolved_by_actor, resolved_at, created_at, updated_at
FROM drift_incidents
WHERE org_id = $1 AND trigger_result_id = $2;

-- name: GetDriftIncidentByID :one
SELECT id, org_id, repo_id, quarantine_record_id, test_spec_id, trigger_result_id, observed_hash, observed_error_type, observed_normalized_message, observed_stack_anchor, observed_failed_locator, closest_signature_id, vector_similarity, embedding_model, judge_model, llm_verdict, confidence, explanation, diagnosis_status, assigned_actor, resolution_action, resolution_notes, fix_pr_url, resolved_by_actor, resolved_at, created_at, updated_at
FROM drift_incidents
WHERE org_id = $1 AND id = $2;

-- name: GetDriftIncidentByIDForUpdate :one
SELECT id, org_id, repo_id, quarantine_record_id, test_spec_id, trigger_result_id, observed_hash, observed_error_type, observed_normalized_message, observed_stack_anchor, observed_failed_locator, closest_signature_id, vector_similarity, embedding_model, judge_model, llm_verdict, confidence, explanation, diagnosis_status, assigned_actor, resolution_action, resolution_notes, fix_pr_url, resolved_by_actor, resolved_at, created_at, updated_at
FROM drift_incidents
WHERE org_id = $1 AND id = $2
FOR UPDATE;

-- name: ListDriftIncidents :many
SELECT
    di.id,
    di.org_id,
    di.repo_id,
    r.github_full_name AS repo_github_full_name,
    di.quarantine_record_id,
    di.test_spec_id,
    di.trigger_result_id,
    di.observed_hash,
    di.observed_error_type,
    di.observed_normalized_message,
    di.observed_stack_anchor,
    di.observed_failed_locator,
    di.closest_signature_id,
    di.vector_similarity,
    di.embedding_model,
    di.judge_model,
    di.llm_verdict,
    di.confidence,
    di.explanation,
    di.diagnosis_status,
    di.assigned_actor,
    di.resolution_action,
    di.resolution_notes,
    di.fix_pr_url,
    di.resolved_by_actor,
    di.resolved_at,
    di.created_at,
    di.updated_at,
    ts.suite,
    ts.file_path,
    ts.canonical_name,
    ts.variant_key,
    ts.current_state AS spec_current_state,
    qr.status AS quarantine_status,
    qr.enforcement_mode,
    qr.reason_summary,
    qr.owner_handle
FROM drift_incidents di
JOIN repositories r
  ON r.org_id = di.org_id AND r.id = di.repo_id
JOIN test_specs ts
  ON ts.org_id = di.org_id AND ts.id = di.test_spec_id
JOIN quarantine_records qr
  ON qr.org_id = di.org_id AND qr.id = di.quarantine_record_id
WHERE di.org_id = $1
  AND (sqlc.narg('repo_id')::uuid IS NULL OR di.repo_id = sqlc.narg('repo_id'))
  AND (sqlc.narg('quarantine_record_id')::uuid IS NULL OR di.quarantine_record_id = sqlc.narg('quarantine_record_id'))
  AND (sqlc.narg('diagnosis_status')::text IS NULL OR di.diagnosis_status = sqlc.narg('diagnosis_status'))
  AND (NOT sqlc.arg('active_only')::boolean OR di.diagnosis_status IN ('OPEN', 'DIAGNOSING'))
ORDER BY
    CASE
        WHEN di.diagnosis_status = 'OPEN' THEN 0
        WHEN di.diagnosis_status = 'DIAGNOSING' THEN 1
        ELSE 2
    END ASC,
    di.created_at DESC,
    di.id DESC
LIMIT $2
OFFSET $3;

-- name: GetDriftIncidentDetailByID :one
SELECT
    di.id,
    di.org_id,
    di.repo_id,
    r.github_full_name AS repo_github_full_name,
    di.quarantine_record_id,
    di.test_spec_id,
    di.trigger_result_id,
    di.observed_hash,
    di.observed_error_type,
    di.observed_normalized_message,
    di.observed_stack_anchor,
    di.observed_failed_locator,
    di.closest_signature_id,
    di.vector_similarity,
    di.embedding_model,
    di.judge_model,
    di.llm_verdict,
    di.confidence,
    di.explanation,
    di.diagnosis_status,
    di.assigned_actor,
    di.resolution_action,
    di.resolution_notes,
    di.fix_pr_url,
    di.resolved_by_actor,
    di.resolved_at,
    di.created_at,
    di.updated_at,
    ts.suite,
    ts.file_path,
    ts.canonical_name,
    ts.variant_key,
    ts.current_state AS spec_current_state,
    qr.status AS quarantine_status,
    qr.enforcement_mode,
    qr.reason_summary,
    qr.owner_handle,
    trr.error_type AS raw_error_type,
    trr.error_message AS raw_error_message,
    trr.stack_trace AS raw_stack_trace,
    trr.failed_locator AS raw_failed_locator,
    trr.artifact_urls,
    trr.diagnostic_context,
    trr.duration_ms,
    trr.retry_count,
    trr.created_at AS observed_at,
    tr.id AS test_run_id,
    tr.run_type,
    tr.github_run_id,
    tr.branch,
    tr.commit_sha,
    tr.pr_number
FROM drift_incidents di
JOIN repositories r
  ON r.org_id = di.org_id AND r.id = di.repo_id
JOIN test_specs ts
  ON ts.org_id = di.org_id AND ts.id = di.test_spec_id
JOIN quarantine_records qr
  ON qr.org_id = di.org_id AND qr.id = di.quarantine_record_id
JOIN test_run_results trr
  ON trr.org_id = di.org_id AND trr.id = di.trigger_result_id
JOIN test_runs tr
  ON tr.org_id = trr.org_id AND tr.id = trr.test_run_id
WHERE di.org_id = $1 AND di.id = $2;

-- name: ClaimDriftIncident :one
UPDATE drift_incidents
SET diagnosis_status = 'DIAGNOSING',
    assigned_actor = $3,
    updated_at = now()
WHERE org_id = $1
  AND id = $2
  AND diagnosis_status IN ('OPEN', 'DIAGNOSING')
RETURNING id, org_id, repo_id, quarantine_record_id, test_spec_id, trigger_result_id, observed_hash, observed_error_type, observed_normalized_message, observed_stack_anchor, observed_failed_locator, closest_signature_id, vector_similarity, embedding_model, judge_model, llm_verdict, confidence, explanation, diagnosis_status, assigned_actor, resolution_action, resolution_notes, fix_pr_url, resolved_by_actor, resolved_at, created_at, updated_at;

-- name: AnnotateDriftIncidentDiagnosis :one
UPDATE drift_incidents
SET diagnosis_status = 'DIAGNOSING',
    assigned_actor = $3,
    resolution_notes = $4,
    updated_at = now()
WHERE org_id = $1
  AND id = $2
  AND diagnosis_status IN ('OPEN', 'DIAGNOSING')
RETURNING id, org_id, repo_id, quarantine_record_id, test_spec_id, trigger_result_id, observed_hash, observed_error_type, observed_normalized_message, observed_stack_anchor, observed_failed_locator, closest_signature_id, vector_similarity, embedding_model, judge_model, llm_verdict, confidence, explanation, diagnosis_status, assigned_actor, resolution_action, resolution_notes, fix_pr_url, resolved_by_actor, resolved_at, created_at, updated_at;

-- name: ResolveDriftIncident :one
UPDATE drift_incidents
SET diagnosis_status = 'RESOLVED',
    resolution_action = $3,
    resolution_notes = $4,
    fix_pr_url = $5,
    resolved_by_actor = $6,
    resolved_at = now(),
    updated_at = now()
WHERE org_id = $1
  AND id = $2
  AND diagnosis_status IN ('OPEN', 'DIAGNOSING')
RETURNING id, org_id, repo_id, quarantine_record_id, test_spec_id, trigger_result_id, observed_hash, observed_error_type, observed_normalized_message, observed_stack_anchor, observed_failed_locator, closest_signature_id, vector_similarity, embedding_model, judge_model, llm_verdict, confidence, explanation, diagnosis_status, assigned_actor, resolution_action, resolution_notes, fix_pr_url, resolved_by_actor, resolved_at, created_at, updated_at;

-- name: ResolveSiblingDriftIncidentsByHash :exec
UPDATE drift_incidents
SET diagnosis_status = 'RESOLVED',
    resolution_action = $4,
    resolution_notes = $5,
    resolved_by_actor = $6,
    resolved_at = now(),
    updated_at = now()
WHERE org_id = $1
  AND quarantine_record_id = $2
  AND observed_hash = $3
  AND id <> $7
  AND diagnosis_status IN ('OPEN', 'DIAGNOSING');

-- name: HasActiveDriftIncidentForHash :one
SELECT EXISTS (
    SELECT 1
    FROM drift_incidents
    WHERE org_id = $1
      AND quarantine_record_id = $2
      AND observed_hash = $3
      AND diagnosis_status IN ('OPEN', 'DIAGNOSING')
)::boolean AS exists;

-- name: CountActiveDriftIncidentsByRecord :one
SELECT COUNT(*)::int
FROM drift_incidents
WHERE org_id = $1
  AND quarantine_record_id = $2
  AND diagnosis_status IN ('OPEN', 'DIAGNOSING');

-- name: ResolveAllActiveDriftIncidentsByRecord :exec
UPDATE drift_incidents
SET diagnosis_status = 'RESOLVED',
    resolution_action = $3,
    resolution_notes = $4,
    fix_pr_url = $5,
    resolved_by_actor = $6,
    resolved_at = now(),
    updated_at = now()
WHERE org_id = $1
  AND quarantine_record_id = $2
  AND (sqlc.narg('exclude_id')::uuid IS NULL OR id <> sqlc.narg('exclude_id'))
  AND diagnosis_status IN ('OPEN', 'DIAGNOSING');
