-- name: UpsertAnalyticsDailyRunMetrics :exec
INSERT INTO analytics_daily_repo_metrics (
    org_id,
    repo_id,
    bucket_date,
    ci_runs_total,
    ci_runs_unblocked,
    masked_known_failures,
    skipped_by_manifest_count,
    drift_detected_count,
    unquarantined_failures_count
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9
)
ON CONFLICT (org_id, repo_id, bucket_date) DO UPDATE SET
    ci_runs_total = analytics_daily_repo_metrics.ci_runs_total + EXCLUDED.ci_runs_total,
    ci_runs_unblocked = analytics_daily_repo_metrics.ci_runs_unblocked + EXCLUDED.ci_runs_unblocked,
    masked_known_failures = analytics_daily_repo_metrics.masked_known_failures + EXCLUDED.masked_known_failures,
    skipped_by_manifest_count = analytics_daily_repo_metrics.skipped_by_manifest_count + EXCLUDED.skipped_by_manifest_count,
    drift_detected_count = analytics_daily_repo_metrics.drift_detected_count + EXCLUDED.drift_detected_count,
    unquarantined_failures_count = analytics_daily_repo_metrics.unquarantined_failures_count + EXCLUDED.unquarantined_failures_count,
    updated_at = now();

-- name: UpsertAnalyticsDailyLifecycleMetrics :exec
INSERT INTO analytics_daily_repo_metrics (
    org_id,
    repo_id,
    bucket_date,
    quarantines_activated,
    quarantines_unquarantined,
    quarantines_retired,
    unquarantine_duration_seconds_sum
) VALUES (
    $1, $2, $3, $4, $5, $6, $7
)
ON CONFLICT (org_id, repo_id, bucket_date) DO UPDATE SET
    quarantines_activated = analytics_daily_repo_metrics.quarantines_activated + EXCLUDED.quarantines_activated,
    quarantines_unquarantined = analytics_daily_repo_metrics.quarantines_unquarantined + EXCLUDED.quarantines_unquarantined,
    quarantines_retired = analytics_daily_repo_metrics.quarantines_retired + EXCLUDED.quarantines_retired,
    unquarantine_duration_seconds_sum = analytics_daily_repo_metrics.unquarantine_duration_seconds_sum + EXCLUDED.unquarantine_duration_seconds_sum,
    updated_at = now();

-- name: ListAnalyticsDailySeries :many
SELECT
    bucket_date,
    COALESCE(SUM(ci_runs_total), 0)::bigint AS ci_runs_total,
    COALESCE(SUM(ci_runs_unblocked), 0)::bigint AS ci_runs_unblocked,
    COALESCE(SUM(masked_known_failures), 0)::bigint AS masked_known_failures,
    COALESCE(SUM(skipped_by_manifest_count), 0)::bigint AS skipped_by_manifest_count,
    COALESCE(SUM(drift_detected_count), 0)::bigint AS drift_detected_count,
    COALESCE(SUM(unquarantined_failures_count), 0)::bigint AS unquarantined_failures_count,
    COALESCE(SUM(quarantines_activated), 0)::bigint AS quarantines_activated,
    COALESCE(SUM(quarantines_unquarantined), 0)::bigint AS quarantines_unquarantined,
    COALESCE(SUM(quarantines_retired), 0)::bigint AS quarantines_retired,
    COALESCE(SUM(unquarantine_duration_seconds_sum), 0)::bigint AS unquarantine_duration_seconds_sum
FROM analytics_daily_repo_metrics
WHERE org_id = $1
  AND bucket_date >= $2
  AND bucket_date <= $3
  AND (sqlc.narg('repo_id')::uuid IS NULL OR repo_id = sqlc.narg('repo_id')::uuid)
GROUP BY bucket_date
ORDER BY bucket_date ASC;

-- name: ListAnalyticsRepoWindowRollups :many
SELECT
    repo_id,
    COALESCE(SUM(ci_runs_total), 0)::bigint AS ci_runs_total,
    COALESCE(SUM(ci_runs_unblocked), 0)::bigint AS ci_runs_unblocked,
    COALESCE(SUM(masked_known_failures), 0)::bigint AS masked_known_failures,
    COALESCE(SUM(skipped_by_manifest_count), 0)::bigint AS skipped_by_manifest_count,
    COALESCE(SUM(drift_detected_count), 0)::bigint AS drift_detected_count,
    COALESCE(SUM(unquarantined_failures_count), 0)::bigint AS unquarantined_failures_count,
    COALESCE(SUM(quarantines_activated), 0)::bigint AS quarantines_activated,
    COALESCE(SUM(quarantines_unquarantined), 0)::bigint AS quarantines_unquarantined,
    COALESCE(SUM(quarantines_retired), 0)::bigint AS quarantines_retired,
    COALESCE(SUM(unquarantine_duration_seconds_sum), 0)::bigint AS unquarantine_duration_seconds_sum
FROM analytics_daily_repo_metrics
WHERE org_id = $1
  AND bucket_date >= $2
  AND bucket_date <= $3
  AND (sqlc.narg('repo_id')::uuid IS NULL OR repo_id = sqlc.narg('repo_id')::uuid)
GROUP BY repo_id;

-- name: ListActiveQuarantineCountsByRepo :many
SELECT
    ts.repo_id,
    COUNT(*)::bigint AS active_count,
    COUNT(*) FILTER (WHERE qr.sla_due_at IS NOT NULL AND qr.sla_due_at <= $2)::bigint AS sla_breached_count
FROM quarantine_records qr
JOIN test_specs ts
  ON ts.org_id = qr.org_id AND ts.id = qr.test_spec_id
WHERE qr.org_id = $1
  AND qr.resolved_at IS NULL
  AND qr.status IN (
      'QUARANTINED',
      'DRIFT_DETECTED',
      'DIAGNOSING',
      'CANDIDATE_RECOVERY',
      'PROPOSED_UNQUARANTINE'
  )
  AND (sqlc.narg('repo_id')::uuid IS NULL OR ts.repo_id = sqlc.narg('repo_id')::uuid)
GROUP BY ts.repo_id;

-- name: ListActiveQuarantineSLARows :many
SELECT
    ts.repo_id,
    ts.suite,
    ts.file_path,
    ts.variant_key,
    ts.owner_team,
    qr.owner_handle,
    qr.sla_due_at,
    qr.sla_notified_tier,
    qr.masked_ci_hits
FROM quarantine_records qr
JOIN test_specs ts
  ON ts.org_id = qr.org_id AND ts.id = qr.test_spec_id
WHERE qr.org_id = $1
  AND qr.resolved_at IS NULL
  AND qr.status IN (
      'QUARANTINED',
      'DRIFT_DETECTED',
      'DIAGNOSING',
      'CANDIDATE_RECOVERY',
      'PROPOSED_UNQUARANTINE'
  )
  AND (sqlc.narg('repo_id')::uuid IS NULL OR ts.repo_id = sqlc.narg('repo_id')::uuid);

-- name: GetMTTUWindowStats :one
SELECT
    COUNT(*)::bigint AS sample_size,
    COALESCE(
        AVG(GREATEST(0::double precision, EXTRACT(EPOCH FROM (qr.resolved_at - qr.quarantined_at)))),
        0::double precision
    )::double precision AS mean_seconds,
    COALESCE(
        PERCENTILE_CONT(0.5) WITHIN GROUP (
            ORDER BY GREATEST(0::double precision, EXTRACT(EPOCH FROM (qr.resolved_at - qr.quarantined_at)))
        ),
        0::double precision
    )::double precision AS median_seconds
FROM quarantine_records qr
JOIN test_specs ts
  ON ts.org_id = qr.org_id AND ts.id = qr.test_spec_id
WHERE qr.org_id = $1
  AND qr.status = 'HEALTHY'
  AND qr.quarantined_at IS NOT NULL
  AND qr.resolved_at IS NOT NULL
  AND qr.reverted_at IS NULL
  AND qr.resolved_at >= $2
  AND qr.resolved_at < $3
  AND (sqlc.narg('repo_id')::uuid IS NULL OR ts.repo_id = sqlc.narg('repo_id')::uuid);

-- name: ListUnresolvedStatusBreakdown :many
SELECT
    qr.status,
    COUNT(*)::bigint AS record_count
FROM quarantine_records qr
JOIN test_specs ts
  ON ts.org_id = qr.org_id AND ts.id = qr.test_spec_id
WHERE qr.org_id = $1
  AND qr.resolved_at IS NULL
  AND (sqlc.narg('repo_id')::uuid IS NULL OR ts.repo_id = sqlc.narg('repo_id')::uuid)
GROUP BY qr.status
ORDER BY record_count DESC, qr.status ASC;
