-- +goose Up
-- +goose StatementBegin

-- Slice 6A: Multi-tenant AI/MCP telemetry ledger, daily pre-computed AI analytics rollups,
-- and automated wasteful-spend alert records.
-- Invariant #1: Every tenant table includes org_id + ENABLE/FORCE ROW LEVEL SECURITY.
-- Invariant #5: Every secondary index leads with org_id.
-- Invariant #10: Ledger/audit tables omit DELETE for app_user.
-- Invariant #23: Stores ONLY structured metadata, hashed prompt_version, token/cost counters,
--                latency, HTTP status, and redacted verdicts/error codes — NEVER raw prompts,
--                raw CI logs, or unredacted stack traces.

-- 1. llm_usage_events: Append-only ledger of internal platform LLM calls
-- (DriftClassifyWorker, ProposalEvaluateWorker, and future embedded assistant).
CREATE TABLE llm_usage_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    repo_id UUID,
    quarantine_record_id UUID,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    prompt_version TEXT NOT NULL DEFAULT '',
    operation TEXT NOT NULL CHECK (
        operation IN ('drift_embed', 'drift_judge', 'pr_relevance_judge', 'ui_assistant')
    ),
    input_tokens INTEGER NOT NULL DEFAULT 0 CHECK (input_tokens >= 0),
    cached_input_tokens INTEGER NOT NULL DEFAULT 0 CHECK (cached_input_tokens >= 0),
    output_tokens INTEGER NOT NULL DEFAULT 0 CHECK (output_tokens >= 0),
    thinking_tokens INTEGER NOT NULL DEFAULT 0 CHECK (thinking_tokens >= 0),
    total_tokens INTEGER NOT NULL DEFAULT 0 CHECK (total_tokens >= 0),
    latency_ms INTEGER NOT NULL DEFAULT 0 CHECK (latency_ms >= 0),
    http_status INTEGER NOT NULL DEFAULT 0 CHECK (http_status >= 0),
    retry_attempt INTEGER NOT NULL DEFAULT 1 CHECK (retry_attempt >= 1),
    estimated_cost_usd_micros BIGINT NOT NULL DEFAULT 0 CHECK (estimated_cost_usd_micros >= 0),
    outcome_verdict TEXT NOT NULL DEFAULT '',
    confidence DOUBLE PRECISION CHECK (confidence IS NULL OR (confidence >= 0.0 AND confidence <= 1.0)),
    error_code TEXT NOT NULL DEFAULT '',
    circuit_broken BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, id),
    CHECK (length(trim(provider)) > 0),
    CHECK (length(trim(model)) > 0),
    FOREIGN KEY (org_id, repo_id) REFERENCES repositories(org_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (org_id, quarantine_record_id) REFERENCES quarantine_records(org_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_llm_usage_events_org_created
    ON llm_usage_events (org_id, created_at DESC);

CREATE INDEX idx_llm_usage_events_org_repo_created
    ON llm_usage_events (org_id, repo_id, created_at DESC)
    WHERE repo_id IS NOT NULL;

CREATE INDEX idx_llm_usage_events_org_op_created
    ON llm_usage_events (org_id, operation, created_at DESC);

CREATE INDEX idx_llm_usage_events_org_record
    ON llm_usage_events (org_id, quarantine_record_id, created_at DESC)
    WHERE quarantine_record_id IS NOT NULL;

ALTER TABLE llm_usage_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE llm_usage_events FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON llm_usage_events
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

-- 2. mcp_tool_invocations: Append-only ledger of external & internal /mcp resource reads and tool calls.
CREATE TABLE mcp_tool_invocations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    repo_id UUID,
    quarantine_record_id UUID,
    actor_id TEXT NOT NULL,
    actor_type TEXT NOT NULL CHECK (actor_type IN ('user', 'ci', 'agent', 'system')),
    api_key_id UUID,
    agent_scoped_token_id UUID,
    client_name TEXT NOT NULL DEFAULT '',
    client_version TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL CHECK (method IN ('resources/read', 'tools/call')),
    target_name TEXT NOT NULL,
    detail_level TEXT NOT NULL DEFAULT '' CHECK (detail_level IN ('', 'summary', 'full')),
    request_bytes INTEGER NOT NULL DEFAULT 0 CHECK (request_bytes >= 0),
    response_bytes INTEGER NOT NULL DEFAULT 0 CHECK (response_bytes >= 0),
    estimated_response_tokens INTEGER NOT NULL DEFAULT 0 CHECK (estimated_response_tokens >= 0),
    latency_ms INTEGER NOT NULL DEFAULT 0 CHECK (latency_ms >= 0),
    status TEXT NOT NULL CHECK (
        status IN ('ok', '403_forbidden', '404_not_found', '409_conflict', '429_rate_limited', 'error')
    ),
    error_code TEXT NOT NULL DEFAULT '',
    productive_transition BOOLEAN NOT NULL DEFAULT false,
    advisory_agent_tokens_used INTEGER CHECK (
        advisory_agent_tokens_used IS NULL OR advisory_agent_tokens_used >= 0
    ),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, id),
    CHECK (length(trim(actor_id)) > 0),
    CHECK (length(trim(target_name)) > 0),
    FOREIGN KEY (org_id, repo_id) REFERENCES repositories(org_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (org_id, quarantine_record_id) REFERENCES quarantine_records(org_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_mcp_invocations_org_created
    ON mcp_tool_invocations (org_id, created_at DESC);

CREATE INDEX idx_mcp_invocations_org_actor_record_created
    ON mcp_tool_invocations (org_id, actor_id, quarantine_record_id, created_at DESC)
    WHERE quarantine_record_id IS NOT NULL;

CREATE INDEX idx_mcp_invocations_org_repo_created
    ON mcp_tool_invocations (org_id, repo_id, created_at DESC)
    WHERE repo_id IS NOT NULL;

ALTER TABLE mcp_tool_invocations ENABLE ROW LEVEL SECURITY;
ALTER TABLE mcp_tool_invocations FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON mcp_tool_invocations
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

-- 3. analytics_daily_ai_metrics: Pre-computed tenant-isolated daily rollup table for AI & MCP FinOps
-- dashboards and real-time budget cap checks without scanning raw event tables.
-- Uses repo_bucket_id = COALESCE(repo_id, '00000000-0000-0000-0000-000000000000') so org-wide
-- calls (repo_id IS NULL) participate safely in the composite PRIMARY KEY while non-null repo_id
-- retains a strict composite tenant FK to repositories(org_id, id).
CREATE TABLE analytics_daily_ai_metrics (
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    repo_bucket_id UUID NOT NULL,
    repo_id UUID,
    bucket_date DATE NOT NULL,
    llm_requests_total INTEGER NOT NULL DEFAULT 0 CHECK (llm_requests_total >= 0),
    llm_errors_total INTEGER NOT NULL DEFAULT 0 CHECK (llm_errors_total >= 0),
    llm_circuit_broken_total INTEGER NOT NULL DEFAULT 0 CHECK (llm_circuit_broken_total >= 0),
    llm_input_tokens BIGINT NOT NULL DEFAULT 0 CHECK (llm_input_tokens >= 0),
    llm_cached_input_tokens BIGINT NOT NULL DEFAULT 0 CHECK (llm_cached_input_tokens >= 0),
    llm_output_tokens BIGINT NOT NULL DEFAULT 0 CHECK (llm_output_tokens >= 0),
    llm_thinking_tokens BIGINT NOT NULL DEFAULT 0 CHECK (llm_thinking_tokens >= 0),
    llm_total_tokens BIGINT NOT NULL DEFAULT 0 CHECK (llm_total_tokens >= 0),
    llm_estimated_cost_usd_micros BIGINT NOT NULL DEFAULT 0 CHECK (llm_estimated_cost_usd_micros >= 0),
    mcp_calls_total INTEGER NOT NULL DEFAULT 0 CHECK (mcp_calls_total >= 0),
    mcp_errors_total INTEGER NOT NULL DEFAULT 0 CHECK (mcp_errors_total >= 0),
    mcp_rate_limited_total INTEGER NOT NULL DEFAULT 0 CHECK (mcp_rate_limited_total >= 0),
    mcp_productive_transitions INTEGER NOT NULL DEFAULT 0 CHECK (mcp_productive_transitions >= 0),
    mcp_estimated_response_tokens BIGINT NOT NULL DEFAULT 0 CHECK (mcp_estimated_response_tokens >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, repo_bucket_id, bucket_date),
    CHECK (
        (repo_id IS NULL AND repo_bucket_id = '00000000-0000-0000-0000-000000000000'::uuid)
        OR (repo_id IS NOT NULL AND repo_bucket_id = repo_id)
    ),
    FOREIGN KEY (org_id, repo_id) REFERENCES repositories(org_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_analytics_daily_ai_org_date
    ON analytics_daily_ai_metrics (org_id, bucket_date DESC, repo_bucket_id);

ALTER TABLE analytics_daily_ai_metrics ENABLE ROW LEVEL SECURITY;
ALTER TABLE analytics_daily_ai_metrics FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON analytics_daily_ai_metrics
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

-- 4. ai_waste_alerts: Deduplicated wasteful-spend and performance-anomaly alerts raised by
-- real-time /mcp & budget guardrails and periodic AITelemetryAuditWorker sweeps.
CREATE TABLE ai_waste_alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    repo_id UUID,
    quarantine_record_id UUID,
    detector_type TEXT NOT NULL CHECK (
        detector_type IN (
            'runaway_tool_loop',
            'thinking_token_bloat',
            'low_roi_agent_proposals',
            'oversized_bundle',
            'llm_retry_burn_spike',
            'llm_budget_warning',
            'llm_budget_cap_reached',
            'mcp_egress_ceiling'
        )
    ),
    severity TEXT NOT NULL CHECK (severity IN ('warning', 'critical')),
    dedupe_key TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'ACKNOWLEDGED', 'RESOLVED')),
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    recommended_action TEXT NOT NULL DEFAULT '',
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    acknowledged_by_user TEXT,
    acknowledged_at TIMESTAMPTZ,
    resolved_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, id),
    CHECK (length(trim(dedupe_key)) > 0),
    CHECK (length(trim(title)) > 0),
    CHECK (length(trim(summary)) > 0),
    CHECK (
        status <> 'ACKNOWLEDGED' OR (acknowledged_by_user IS NOT NULL AND length(trim(acknowledged_by_user)) > 0)
    ),
    FOREIGN KEY (org_id, repo_id) REFERENCES repositories(org_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (org_id, quarantine_record_id) REFERENCES quarantine_records(org_id, id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX uq_ai_waste_alerts_org_open_dedupe
    ON ai_waste_alerts (org_id, dedupe_key)
    WHERE status = 'OPEN';

CREATE INDEX idx_ai_waste_alerts_org_status_created
    ON ai_waste_alerts (org_id, status, created_at DESC);

CREATE INDEX idx_ai_waste_alerts_org_repo_created
    ON ai_waste_alerts (org_id, repo_id, created_at DESC)
    WHERE repo_id IS NOT NULL;

ALTER TABLE ai_waste_alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE ai_waste_alerts FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON ai_waste_alerts
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

-- Least-privilege grants for non-superuser app_user.
-- All AI telemetry & waste alert tables intentionally omit DELETE (Invariant #10).
-- mcp_tool_invocations grants UPDATE solely to finalize atomically reserved rate-limit slots.
GRANT SELECT, INSERT ON TABLE llm_usage_events TO app_user;
GRANT SELECT, INSERT, UPDATE ON TABLE mcp_tool_invocations TO app_user;
GRANT SELECT, INSERT, UPDATE ON TABLE analytics_daily_ai_metrics TO app_user;
GRANT SELECT, INSERT, UPDATE ON TABLE ai_waste_alerts TO app_user;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM llm_usage_events)
       OR EXISTS (SELECT 1 FROM mcp_tool_invocations)
       OR EXISTS (SELECT 1 FROM ai_waste_alerts) THEN
        RAISE EXCEPTION 'Refusing destructive rollback of 00014: AI telemetry or waste alert audit tables contain records; archive history before rolling back';
    END IF;
END
$$;

DROP TABLE IF EXISTS ai_waste_alerts;
DROP TABLE IF EXISTS analytics_daily_ai_metrics;
DROP TABLE IF EXISTS mcp_tool_invocations;
DROP TABLE IF EXISTS llm_usage_events;
-- +goose StatementEnd
