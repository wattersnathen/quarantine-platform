-- name: LockOrganizationForUpdate :one
SELECT *
FROM organizations
WHERE id = $1
FOR NO KEY UPDATE;

-- name: LockOrganizationForShare :one
-- Conflicts with FOR NO KEY UPDATE taken by PauseOrgAutonomy / UpdateOrganizationPolicy
-- while allowing concurrent readers across repositories in the same org.
SELECT id
FROM organizations
WHERE id = $1
FOR SHARE;

-- name: LockRepositoryForShare :one
-- Conflicts with FOR NO KEY UPDATE taken by PauseRepoAutonomy / UpdateRepositoryPolicy
-- while allowing concurrent readers on the same repository.
SELECT id
FROM repositories
WHERE org_id = $1 AND id = $2
FOR SHARE;

-- name: SetOrganizationAutonomyPaused :one
UPDATE organizations
SET plan_limits = jsonb_set(
    CASE
        WHEN jsonb_typeof(plan_limits) = 'object' THEN plan_limits
        ELSE '{}'::jsonb
    END,
    '{autonomy_paused}',
    to_jsonb($2::boolean),
    true
)
WHERE id = $1
RETURNING *;

-- name: SetRepositoryAutonomyPaused :one
UPDATE repositories
SET policy_config = jsonb_set(
    CASE
        WHEN jsonb_typeof(policy_config) = 'object' THEN policy_config
        ELSE '{}'::jsonb
    END,
    '{autonomy_paused}',
    to_jsonb($3::boolean),
    true
)
WHERE org_id = $1 AND id = $2
RETURNING id, org_id, github_full_name, github_installation_id, policy_config, created_at, default_branch, rerun_workflow_file, quarantine_yaml_sha, quarantine_yaml_synced_at, quarantine_yaml_error;

-- name: CountActiveAutoQuarantinesByRepo :one
SELECT COUNT(*)::int
FROM quarantine_records qr
JOIN test_specs ts
  ON ts.org_id = qr.org_id AND ts.id = qr.test_spec_id
WHERE qr.org_id = $1
  AND ts.repo_id = $2
  AND qr.resolved_at IS NULL
  AND qr.autonomy_origin = 'policy_engine'
  AND qr.status IN ('QUARANTINED', 'DRIFT_DETECTED', 'DIAGNOSING', 'CANDIDATE_RECOVERY', 'PROPOSED_UNQUARANTINE');

-- name: CountTrackedSpecsByRepo :one
SELECT COUNT(*)::int
FROM test_specs
WHERE org_id = $1
  AND repo_id = $2
  AND current_state <> 'RETIRED';

-- name: UpdateTestSpecHumanLock :one
UPDATE test_specs
SET human_locked = $3,
    human_lock_reason = $4,
    human_locked_by = $5,
    human_locked_at = $6,
    updated_at = now()
WHERE org_id = $1 AND id = $2
RETURNING id, org_id, repo_id, test_key, suite, file_path, canonical_name, variant_key, owner_team, current_state, last_seen_at, created_at, updated_at, describe_hierarchy, test_title, owner_source, last_seen_on_default_branch_at, human_locked, human_lock_reason, human_locked_by, human_locked_at, repropose_cooldown_until, last_human_override_reason, last_human_override_by, last_human_override_at;

-- name: SetTestSpecReproposeCooldown :exec
UPDATE test_specs
SET repropose_cooldown_until = $3,
    last_human_override_reason = $4,
    last_human_override_by = $5,
    last_human_override_at = now(),
    updated_at = now()
WHERE org_id = $1 AND id = $2;

-- name: RevertQuarantineRecord :one
UPDATE quarantine_records
SET status = 'HEALTHY',
    resolved_at = $3,
    reverted_by_user = $4,
    reverted_at = $3,
    revert_reason = $5,
    updated_at = now()
WHERE org_id = $1 AND id = $2 AND resolved_at IS NULL
RETURNING *;

-- name: UpsertAnalyticsDailyShadowMetrics :exec
INSERT INTO analytics_daily_repo_metrics (
    org_id,
    repo_id,
    bucket_date,
    shadow_runs_total,
    shadow_runs_would_unblock,
    shadow_masked_known_failures,
    shadow_skipped_would_count,
    shadow_drift_unevaluated_count
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8
)
ON CONFLICT (org_id, repo_id, bucket_date) DO UPDATE SET
    shadow_runs_total = analytics_daily_repo_metrics.shadow_runs_total + EXCLUDED.shadow_runs_total,
    shadow_runs_would_unblock = analytics_daily_repo_metrics.shadow_runs_would_unblock + EXCLUDED.shadow_runs_would_unblock,
    shadow_masked_known_failures = analytics_daily_repo_metrics.shadow_masked_known_failures + EXCLUDED.shadow_masked_known_failures,
    shadow_skipped_would_count = analytics_daily_repo_metrics.shadow_skipped_would_count + EXCLUDED.shadow_skipped_would_count,
    shadow_drift_unevaluated_count = analytics_daily_repo_metrics.shadow_drift_unevaluated_count + EXCLUDED.shadow_drift_unevaluated_count,
    updated_at = now();

-- name: UpsertAnalyticsDailyAutonomyMetrics :exec
INSERT INTO analytics_daily_repo_metrics (
    org_id,
    repo_id,
    bucket_date,
    auto_quarantines_activated,
    auto_quarantines_reverted,
    auto_unquarantines_completed
) VALUES (
    $1, $2, $3, $4, $5, $6
)
ON CONFLICT (org_id, repo_id, bucket_date) DO UPDATE SET
    auto_quarantines_activated = analytics_daily_repo_metrics.auto_quarantines_activated + EXCLUDED.auto_quarantines_activated,
    auto_quarantines_reverted = analytics_daily_repo_metrics.auto_quarantines_reverted + EXCLUDED.auto_quarantines_reverted,
    auto_unquarantines_completed = analytics_daily_repo_metrics.auto_unquarantines_completed + EXCLUDED.auto_unquarantines_completed,
    updated_at = now();

-- name: ListShadowROIDailySeries :many
SELECT
    bucket_date,
    COALESCE(SUM(shadow_runs_total), 0)::bigint AS shadow_runs_total,
    COALESCE(SUM(shadow_runs_would_unblock), 0)::bigint AS shadow_runs_would_unblock,
    COALESCE(SUM(shadow_masked_known_failures), 0)::bigint AS shadow_masked_known_failures,
    COALESCE(SUM(shadow_skipped_would_count), 0)::bigint AS shadow_skipped_would_count,
    COALESCE(SUM(shadow_drift_unevaluated_count), 0)::bigint AS shadow_drift_unevaluated_count,
    COALESCE(SUM(auto_quarantines_activated), 0)::bigint AS auto_quarantines_activated,
    COALESCE(SUM(auto_quarantines_reverted), 0)::bigint AS auto_quarantines_reverted,
    COALESCE(SUM(auto_unquarantines_completed), 0)::bigint AS auto_unquarantines_completed
FROM analytics_daily_repo_metrics
WHERE org_id = $1
  AND bucket_date >= $2
  AND bucket_date <= $3
  AND (sqlc.narg('repo_id')::uuid IS NULL OR repo_id = sqlc.narg('repo_id')::uuid)
GROUP BY bucket_date
ORDER BY bucket_date ASC;

-- name: ListShadowROIRepoRollups :many
SELECT
    repo_id,
    COALESCE(SUM(shadow_runs_total), 0)::bigint AS shadow_runs_total,
    COALESCE(SUM(shadow_runs_would_unblock), 0)::bigint AS shadow_runs_would_unblock,
    COALESCE(SUM(shadow_masked_known_failures), 0)::bigint AS shadow_masked_known_failures,
    COALESCE(SUM(shadow_skipped_would_count), 0)::bigint AS shadow_skipped_would_count,
    COALESCE(SUM(shadow_drift_unevaluated_count), 0)::bigint AS shadow_drift_unevaluated_count,
    COALESCE(SUM(auto_quarantines_activated), 0)::bigint AS auto_quarantines_activated,
    COALESCE(SUM(auto_quarantines_reverted), 0)::bigint AS auto_quarantines_reverted,
    COALESCE(SUM(auto_unquarantines_completed), 0)::bigint AS auto_unquarantines_completed
FROM analytics_daily_repo_metrics
WHERE org_id = $1
  AND bucket_date >= $2
  AND bucket_date <= $3
  AND (sqlc.narg('repo_id')::uuid IS NULL OR repo_id = sqlc.narg('repo_id')::uuid)
GROUP BY repo_id;

-- name: CountShadowAutonomyEvents :one
SELECT
    COUNT(*) FILTER (WHERE event_type = 'autonomy.shadow.would_quarantine')::bigint AS would_auto_quarantine_count,
    COUNT(*) FILTER (WHERE event_type = 'autonomy.shadow.would_unquarantine')::bigint AS would_auto_unquarantine_count
FROM domain_events
WHERE org_id = $1
  AND event_type IN ('autonomy.shadow.would_quarantine', 'autonomy.shadow.would_unquarantine')
  AND occurred_at >= $2
  AND occurred_at < $3
  AND (sqlc.narg('repo_id')::text IS NULL OR payload->>'repo_id' = sqlc.narg('repo_id')::text);

-- name: InsertLLMHumanFeedback :exec
INSERT INTO llm_human_feedback (
    org_id,
    repo_id,
    quarantine_record_id,
    test_spec_id,
    llm_usage_event_id,
    llm_operation,
    model,
    prompt_version,
    llm_verdict,
    llm_confidence,
    human_decision,
    agreed_with_llm,
    decided_by_user,
    decision_surface,
    notes
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15
)
ON CONFLICT (org_id, llm_usage_event_id) WHERE llm_usage_event_id IS NOT NULL DO NOTHING;

-- name: GetLLMUsageEventByID :one
SELECT *
FROM llm_usage_events
WHERE org_id = $1
  AND id = $2;

-- name: GetLatestLLMUsageByRecordAndOperation :one
SELECT e.*
FROM llm_usage_events e
WHERE e.org_id = $1
  AND e.quarantine_record_id = $2
  AND e.operation = $3
  AND e.circuit_broken = false
  AND e.outcome_verdict <> ''
  AND e.created_at <= $4
  AND NOT EXISTS (
      SELECT 1
      FROM llm_human_feedback f
      WHERE f.org_id = e.org_id
        AND f.llm_usage_event_id = e.id
  )
ORDER BY e.created_at DESC
LIMIT 1;

-- name: GetLatestLLMUsageBySpecAndOperation :one
SELECT e.*
FROM llm_usage_events e
WHERE e.org_id = $1
  AND e.test_spec_id = $2
  AND e.operation = $3
  AND e.circuit_broken = false
  AND e.outcome_verdict <> ''
  AND e.created_at <= $4
  AND NOT EXISTS (
      SELECT 1
      FROM llm_human_feedback f
      WHERE f.org_id = e.org_id
        AND f.llm_usage_event_id = e.id
  )
ORDER BY e.created_at DESC
LIMIT 1;

-- name: ListLLMHumanAgreementSummary :many
SELECT
    llm_operation,
    model,
    prompt_version,
    COUNT(*)::bigint AS total_feedback,
    COUNT(*) FILTER (WHERE agreed_with_llm = true)::bigint AS agreed_count,
    COUNT(*) FILTER (WHERE agreed_with_llm = false)::bigint AS disagreed_count,
    COUNT(*) FILTER (WHERE human_decision = 'reverted')::bigint AS reverted_count,
    COALESCE(AVG(llm_confidence) FILTER (WHERE agreed_with_llm = true), 0)::double precision AS avg_agreed_confidence,
    COALESCE(AVG(llm_confidence) FILTER (WHERE agreed_with_llm = false), 0)::double precision AS avg_disagreed_confidence
FROM llm_human_feedback
WHERE org_id = $1
  AND created_at >= $2
  AND created_at < $3
  AND (sqlc.narg('repo_id')::uuid IS NULL OR repo_id = sqlc.narg('repo_id')::uuid)
GROUP BY llm_operation, model, prompt_version
ORDER BY total_feedback DESC, llm_operation ASC, model ASC;

-- name: ListLLMHumanFeedback :many
SELECT *
FROM llm_human_feedback
WHERE org_id = $1
  AND (sqlc.narg('repo_id')::uuid IS NULL OR repo_id = sqlc.narg('repo_id')::uuid)
  AND (sqlc.narg('quarantine_record_id')::uuid IS NULL OR quarantine_record_id = sqlc.narg('quarantine_record_id')::uuid)
ORDER BY created_at DESC, id DESC
LIMIT $2 OFFSET $3;
