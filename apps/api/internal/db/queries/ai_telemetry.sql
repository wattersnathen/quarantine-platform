-- name: InsertLLMUsageEvent :one
INSERT INTO llm_usage_events (
    org_id,
    repo_id,
    quarantine_record_id,
    test_spec_id,
    provider,
    model,
    prompt_version,
    operation,
    input_tokens,
    cached_input_tokens,
    output_tokens,
    thinking_tokens,
    total_tokens,
    latency_ms,
    http_status,
    retry_attempt,
    estimated_cost_usd_micros,
    outcome_verdict,
    confidence,
    error_code,
    circuit_broken
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21
)
RETURNING *;

-- name: InsertMCPToolInvocation :one
INSERT INTO mcp_tool_invocations (
    org_id,
    repo_id,
    quarantine_record_id,
    actor_id,
    actor_type,
    api_key_id,
    agent_scoped_token_id,
    client_name,
    client_version,
    method,
    target_name,
    detail_level,
    request_bytes,
    response_bytes,
    estimated_response_tokens,
    latency_ms,
    status,
    error_code,
    productive_transition,
    advisory_agent_tokens_used
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20
)
RETURNING *;

-- name: FinalizeMCPToolInvocation :exec
UPDATE mcp_tool_invocations
SET repo_id = COALESCE(sqlc.narg('repo_id')::uuid, repo_id),
    response_bytes = $3,
    estimated_response_tokens = $4,
    latency_ms = $5,
    status = $6,
    error_code = $7,
    productive_transition = $8
WHERE org_id = $1
  AND id = $2;

-- name: AcquireMCPRateLimitLock :exec
SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2));

-- name: UpsertAnalyticsDailyAIMetricsLLM :exec
INSERT INTO analytics_daily_ai_metrics (
    org_id,
    repo_bucket_id,
    repo_id,
    bucket_date,
    llm_requests_total,
    llm_errors_total,
    llm_circuit_broken_total,
    llm_input_tokens,
    llm_cached_input_tokens,
    llm_output_tokens,
    llm_thinking_tokens,
    llm_total_tokens,
    llm_estimated_cost_usd_micros
) VALUES (
    $1,
    COALESCE(sqlc.narg('repo_id')::uuid, '00000000-0000-0000-0000-000000000000'::uuid),
    sqlc.narg('repo_id')::uuid,
    $2,
    $3, $4, $5, $6, $7, $8, $9, $10, $11
)
ON CONFLICT (org_id, repo_bucket_id, bucket_date) DO UPDATE SET
    llm_requests_total = analytics_daily_ai_metrics.llm_requests_total + EXCLUDED.llm_requests_total,
    llm_errors_total = analytics_daily_ai_metrics.llm_errors_total + EXCLUDED.llm_errors_total,
    llm_circuit_broken_total = analytics_daily_ai_metrics.llm_circuit_broken_total + EXCLUDED.llm_circuit_broken_total,
    llm_input_tokens = analytics_daily_ai_metrics.llm_input_tokens + EXCLUDED.llm_input_tokens,
    llm_cached_input_tokens = analytics_daily_ai_metrics.llm_cached_input_tokens + EXCLUDED.llm_cached_input_tokens,
    llm_output_tokens = analytics_daily_ai_metrics.llm_output_tokens + EXCLUDED.llm_output_tokens,
    llm_thinking_tokens = analytics_daily_ai_metrics.llm_thinking_tokens + EXCLUDED.llm_thinking_tokens,
    llm_total_tokens = analytics_daily_ai_metrics.llm_total_tokens + EXCLUDED.llm_total_tokens,
    llm_estimated_cost_usd_micros = analytics_daily_ai_metrics.llm_estimated_cost_usd_micros + EXCLUDED.llm_estimated_cost_usd_micros,
    updated_at = now();

-- name: UpsertAnalyticsDailyAIMetricsMCP :exec
INSERT INTO analytics_daily_ai_metrics (
    org_id,
    repo_bucket_id,
    repo_id,
    bucket_date,
    mcp_calls_total,
    mcp_errors_total,
    mcp_rate_limited_total,
    mcp_productive_transitions,
    mcp_estimated_response_tokens
) VALUES (
    $1,
    COALESCE(sqlc.narg('repo_id')::uuid, '00000000-0000-0000-0000-000000000000'::uuid),
    sqlc.narg('repo_id')::uuid,
    $2,
    $3, $4, $5, $6, $7
)
ON CONFLICT (org_id, repo_bucket_id, bucket_date) DO UPDATE SET
    mcp_calls_total = analytics_daily_ai_metrics.mcp_calls_total + EXCLUDED.mcp_calls_total,
    mcp_errors_total = analytics_daily_ai_metrics.mcp_errors_total + EXCLUDED.mcp_errors_total,
    mcp_rate_limited_total = analytics_daily_ai_metrics.mcp_rate_limited_total + EXCLUDED.mcp_rate_limited_total,
    mcp_productive_transitions = analytics_daily_ai_metrics.mcp_productive_transitions + EXCLUDED.mcp_productive_transitions,
    mcp_estimated_response_tokens = analytics_daily_ai_metrics.mcp_estimated_response_tokens + EXCLUDED.mcp_estimated_response_tokens,
    updated_at = now();

-- name: GetDailyAndMonthlyAISpend :one
SELECT
    COALESCE(SUM(llm_total_tokens) FILTER (WHERE bucket_date >= $2), 0)::bigint AS monthly_llm_tokens,
    COALESCE(SUM(llm_estimated_cost_usd_micros) FILTER (WHERE bucket_date = $3), 0)::bigint AS daily_llm_cost_usd_micros,
    COALESCE(SUM(mcp_estimated_response_tokens) FILTER (WHERE bucket_date = $3), 0)::bigint AS daily_mcp_response_tokens,
    COALESCE(SUM(mcp_calls_total) FILTER (WHERE bucket_date = $3), 0)::bigint AS daily_mcp_calls
FROM analytics_daily_ai_metrics
WHERE org_id = $1
  AND bucket_date >= $2
  AND (sqlc.narg('repo_id')::uuid IS NULL OR repo_id = sqlc.narg('repo_id')::uuid);

-- name: GetRecentLLMErrorRate :one
SELECT
    COUNT(*)::bigint AS total_calls,
    COUNT(*) FILTER (
        WHERE http_status >= 500
           OR http_status = 429
           OR (http_status = 0 AND error_code <> '')
    )::bigint AS error_calls
FROM llm_usage_events
WHERE org_id = $1
  AND circuit_broken = false
  AND created_at >= $2;

-- name: CountRecentMCPCallsForActorRecord :one
WITH latest_productive AS (
    SELECT MAX(lp_m.created_at) AS last_prod_at
    FROM mcp_tool_invocations lp_m
    WHERE lp_m.org_id = $1
      AND lp_m.actor_id = $2
      AND lp_m.quarantine_record_id = $3
      AND lp_m.created_at >= $4
      AND lp_m.productive_transition = true
)
SELECT
    COUNT(*)::bigint AS total_calls,
    COUNT(*) FILTER (WHERE m.productive_transition = true)::bigint AS productive_calls,
    COUNT(*) FILTER (
        WHERE m.productive_transition = false
          AND (lp.last_prod_at IS NULL OR m.created_at > lp.last_prod_at)
    )::bigint AS non_productive_since_last_progress
FROM mcp_tool_invocations m
CROSS JOIN latest_productive lp
WHERE m.org_id = $1
  AND m.actor_id = $2
  AND m.quarantine_record_id = $3
  AND m.created_at >= $4;

-- name: ListAnalyticsDailyAISeries :many
SELECT
    bucket_date,
    COALESCE(SUM(llm_requests_total), 0)::bigint AS llm_requests_total,
    COALESCE(SUM(llm_errors_total), 0)::bigint AS llm_errors_total,
    COALESCE(SUM(llm_circuit_broken_total), 0)::bigint AS llm_circuit_broken_total,
    COALESCE(SUM(llm_input_tokens), 0)::bigint AS llm_input_tokens,
    COALESCE(SUM(llm_cached_input_tokens), 0)::bigint AS llm_cached_input_tokens,
    COALESCE(SUM(llm_output_tokens), 0)::bigint AS llm_output_tokens,
    COALESCE(SUM(llm_thinking_tokens), 0)::bigint AS llm_thinking_tokens,
    COALESCE(SUM(llm_total_tokens), 0)::bigint AS llm_total_tokens,
    COALESCE(SUM(llm_estimated_cost_usd_micros), 0)::bigint AS llm_estimated_cost_usd_micros,
    COALESCE(SUM(mcp_calls_total), 0)::bigint AS mcp_calls_total,
    COALESCE(SUM(mcp_errors_total), 0)::bigint AS mcp_errors_total,
    COALESCE(SUM(mcp_rate_limited_total), 0)::bigint AS mcp_rate_limited_total,
    COALESCE(SUM(mcp_productive_transitions), 0)::bigint AS mcp_productive_transitions,
    COALESCE(SUM(mcp_estimated_response_tokens), 0)::bigint AS mcp_estimated_response_tokens
FROM analytics_daily_ai_metrics
WHERE org_id = $1
  AND bucket_date >= $2
  AND bucket_date <= $3
  AND (sqlc.narg('repo_id')::uuid IS NULL OR repo_id = sqlc.narg('repo_id')::uuid)
GROUP BY bucket_date
ORDER BY bucket_date ASC;

-- name: ListLLMOperationBreakdown :many
SELECT
    operation,
    model,
    COUNT(*)::bigint AS request_count,
    COUNT(*) FILTER (WHERE error_code <> '' OR http_status >= 400)::bigint AS error_count,
    COALESCE(SUM(input_tokens), 0)::bigint AS input_tokens,
    COALESCE(SUM(cached_input_tokens), 0)::bigint AS cached_input_tokens,
    COALESCE(SUM(output_tokens), 0)::bigint AS output_tokens,
    COALESCE(SUM(thinking_tokens), 0)::bigint AS thinking_tokens,
    COALESCE(SUM(total_tokens), 0)::bigint AS total_tokens,
    COALESCE(SUM(estimated_cost_usd_micros), 0)::bigint AS estimated_cost_usd_micros,
    COALESCE(AVG(latency_ms), 0)::double precision AS avg_latency_ms
FROM llm_usage_events
WHERE org_id = $1
  AND created_at >= $2
  AND created_at < $3
  AND (sqlc.narg('repo_id')::uuid IS NULL OR repo_id = sqlc.narg('repo_id')::uuid)
GROUP BY operation, model
ORDER BY estimated_cost_usd_micros DESC, request_count DESC;

-- name: ListMCPTargetBreakdown :many
SELECT
    method,
    target_name,
    COUNT(*)::bigint AS call_count,
    COUNT(*) FILTER (WHERE status <> 'ok')::bigint AS error_count,
    COUNT(*) FILTER (WHERE status = '429_rate_limited')::bigint AS rate_limited_count,
    COUNT(*) FILTER (WHERE productive_transition = true)::bigint AS productive_count,
    COALESCE(SUM(estimated_response_tokens), 0)::bigint AS estimated_response_tokens,
    COALESCE(AVG(latency_ms), 0)::double precision AS avg_latency_ms
FROM mcp_tool_invocations
WHERE org_id = $1
  AND created_at >= $2
  AND created_at < $3
  AND (sqlc.narg('repo_id')::uuid IS NULL OR repo_id = sqlc.narg('repo_id')::uuid)
GROUP BY method, target_name
ORDER BY call_count DESC, target_name ASC;

-- name: ListThinkingTokenBloatCandidates :many
SELECT
    id,
    repo_id,
    quarantine_record_id,
    model,
    operation,
    output_tokens,
    thinking_tokens,
    total_tokens,
    estimated_cost_usd_micros,
    created_at
FROM llm_usage_events
WHERE org_id = $1
  AND created_at >= $2
  AND circuit_broken = false
  AND (
      (output_tokens > 0 AND thinking_tokens::bigint > output_tokens::bigint * 3 AND thinking_tokens >= 100)
      OR total_tokens > $3
  )
ORDER BY created_at DESC
LIMIT 25;

-- name: ListRunawayMCPLoopCandidates :many
WITH per_actor_record AS (
    SELECT
        actor_id,
        actor_type,
        quarantine_record_id,
        COALESCE(MAX(repo_id::text), '')::text AS repo_id_text,
        COALESCE(MAX(agent_scoped_token_id::text), '')::text AS agent_scoped_token_id_text,
        MAX(created_at) FILTER (WHERE productive_transition = true) AS last_prod_at,
        COUNT(*)::bigint AS total_calls
    FROM mcp_tool_invocations
    WHERE org_id = $1
      AND quarantine_record_id IS NOT NULL
      AND created_at >= $2
    GROUP BY actor_id, actor_type, quarantine_record_id
)
SELECT
    p.actor_id,
    p.actor_type,
    p.repo_id_text,
    p.quarantine_record_id,
    p.agent_scoped_token_id_text,
    p.total_calls AS call_count,
    (
        SELECT COUNT(*)::bigint
        FROM mcp_tool_invocations m
        WHERE m.org_id = $1
          AND m.actor_id = p.actor_id
          AND m.quarantine_record_id = p.quarantine_record_id
          AND m.created_at >= $2
          AND m.productive_transition = false
          AND (p.last_prod_at IS NULL OR m.created_at > p.last_prod_at)
    )::bigint AS non_productive_since_last_progress
FROM per_actor_record p
WHERE p.total_calls >= sqlc.arg('min_calls')::bigint;

-- name: ListLowROIAgentProposalStats :many
SELECT
    proposed_by_actor,
    repo_id,
    COUNT(*)::bigint AS decided_count,
    COUNT(*) FILTER (WHERE decision = 'APPROVED')::bigint AS approved_count,
    COUNT(*) FILTER (WHERE decision = 'REJECTED')::bigint AS rejected_count
FROM approval_requests
WHERE org_id = $1
  AND proposed_by_actor_type = 'agent'
  AND decision IN ('APPROVED', 'REJECTED')
  AND decided_at >= $2
GROUP BY proposed_by_actor, repo_id
HAVING COUNT(*) >= sqlc.arg('min_decided')::bigint;

-- name: CreateAIWasteAlertIfNotOpen :one
INSERT INTO ai_waste_alerts (
    org_id,
    repo_id,
    quarantine_record_id,
    detector_type,
    severity,
    dedupe_key,
    status,
    title,
    summary,
    recommended_action,
    metadata
) VALUES (
    $1, $2, $3, $4, $5, $6, 'OPEN', $7, $8, $9, $10
)
ON CONFLICT (org_id, dedupe_key) WHERE status = 'OPEN' DO NOTHING
RETURNING *;

-- name: ListAIWasteAlerts :many
SELECT *
FROM ai_waste_alerts
WHERE org_id = $1
  AND (sqlc.narg('repo_id')::uuid IS NULL OR repo_id = sqlc.narg('repo_id')::uuid)
  AND (sqlc.narg('status')::text IS NULL OR status = sqlc.narg('status')::text)
  AND (sqlc.narg('detector_type')::text IS NULL OR detector_type = sqlc.narg('detector_type')::text)
ORDER BY
    CASE status WHEN 'OPEN' THEN 0 WHEN 'ACKNOWLEDGED' THEN 1 ELSE 2 END ASC,
    created_at DESC,
    id DESC
LIMIT $2 OFFSET $3;

-- name: GetAIWasteAlertByID :one
SELECT *
FROM ai_waste_alerts
WHERE org_id = $1
  AND id = $2;

-- name: AcknowledgeAIWasteAlert :one
UPDATE ai_waste_alerts
SET status = 'ACKNOWLEDGED',
    acknowledged_by_user = $3,
    acknowledged_at = now(),
    updated_at = now()
WHERE org_id = $1
  AND id = $2
  AND status = 'OPEN'
RETURNING *;

-- name: CountOpenAIWasteAlerts :one
SELECT COUNT(*)::bigint
FROM ai_waste_alerts
WHERE org_id = $1
  AND status = 'OPEN'
  AND (sqlc.narg('repo_id')::uuid IS NULL OR repo_id = sqlc.narg('repo_id')::uuid);

-- name: GetRepoIngestDiagnostics :one
SELECT
    COUNT(*)::bigint AS total_runs_7d,
    COUNT(*) FILTER (WHERE run_type = 'ci')::bigint AS ci_runs_7d,
    COUNT(*) FILTER (WHERE run_type = 'ci' AND pr_number IS NOT NULL)::bigint AS pr_runs_7d,
    COALESCE(MAX(created_at), '0001-01-01T00:00:00Z'::timestamptz)::timestamptz AS latest_run_at
FROM test_runs
WHERE org_id = $1
  AND repo_id = $2
  AND created_at >= $3;
