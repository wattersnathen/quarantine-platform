-- +goose Up
-- +goose StatementBegin

-- Slice 6B: Configurable Evidence-Based Autonomy Engine, Shadow Mode & Layer 3 Human-Agreement Feedback.
-- Invariant #1: Every tenant table includes org_id + ENABLE/FORCE ROW LEVEL SECURITY.
-- Invariant #5: Every secondary index leads with org_id.
-- Invariant #10: Audit/feedback tables omit DELETE for app_user.
-- Invariant #25: Pre-computed daily rollup counters updated atomically inside WithTenantTx;
--                reverted automated quarantines are excluded from MTTU calculations.

-- 1. Shadow Mode provenance on test_runs:
-- When shadow_mode = true, ci_verdict mirrors the native test-runner exit code while
-- shadow_verdict records the counterfactual platform verdict had enforcement been active.
ALTER TABLE test_runs
    ADD COLUMN shadow_mode BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN shadow_verdict TEXT CHECK (shadow_verdict IS NULL OR shadow_verdict IN ('pass', 'fail'));

ALTER TABLE test_runs
    ADD CONSTRAINT chk_test_runs_shadow_verdict_consistency CHECK (
        (NOT shadow_mode AND shadow_verdict IS NULL)
        OR (shadow_mode AND shadow_verdict IN ('pass', 'fail'))
    );

-- Persist observation-time shadow skip classification so analytics reconciliation
-- preserves the exact soft_fail vs skip distinction even if enforcement_mode later changes.
ALTER TABLE test_run_results
    ADD COLUMN shadow_would_skip BOOLEAN NOT NULL DEFAULT false;

-- 2. Autonomy origin, originating LLM usage identity, and 1-click Undo revert metadata on quarantine_records:
ALTER TABLE quarantine_records
    ADD COLUMN autonomy_origin TEXT NOT NULL DEFAULT 'human' CHECK (
        autonomy_origin IN ('human', 'agent_proposal', 'policy_engine')
    ),
    ADD COLUMN llm_usage_event_id UUID,
    ADD COLUMN reverted_by_user TEXT,
    ADD COLUMN reverted_at TIMESTAMPTZ,
    ADD COLUMN revert_reason TEXT NOT NULL DEFAULT '';

ALTER TABLE quarantine_records
    ADD CONSTRAINT fk_quarantine_records_org_llm_usage
        FOREIGN KEY (org_id, llm_usage_event_id) REFERENCES llm_usage_events(org_id, id) ON DELETE RESTRICT;

ALTER TABLE drift_incidents
    ADD COLUMN llm_usage_event_id UUID,
    ADD CONSTRAINT fk_drift_incidents_org_llm_usage
        FOREIGN KEY (org_id, llm_usage_event_id) REFERENCES llm_usage_events(org_id, id) ON DELETE RESTRICT;

ALTER TABLE quarantine_records
    ADD CONSTRAINT chk_quarantine_records_revert_consistency CHECK (
        (reverted_at IS NULL AND reverted_by_user IS NULL)
        OR (reverted_at IS NOT NULL AND reverted_by_user IS NOT NULL AND length(trim(reverted_by_user)) > 0)
    );

-- Fast org-leading partial index for counting active policy_engine auto-quarantines
-- when evaluating hard_max_auto_quarantine_ratio ceilings.
CREATE INDEX idx_quarantine_records_org_auto_active
    ON quarantine_records (org_id, test_spec_id)
    WHERE resolved_at IS NULL
      AND autonomy_origin = 'policy_engine'
      AND status IN (
          'QUARANTINED',
          'DRIFT_DETECTED',
          'DIAGNOSING',
          'CANDIDATE_RECOVERY',
          'PROPOSED_UNQUARANTINE'
      );

-- 3. Per-spec human locks & repropose cooldown metadata on test_specs:
-- Supports direct operator human locks (independent of spec_overrides globs) and
-- enforces repropose_cooldown_hours after human rejection or 1-click Undo.
ALTER TABLE test_specs
    ADD COLUMN human_locked BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN human_lock_reason TEXT NOT NULL DEFAULT '',
    ADD COLUMN human_locked_by TEXT,
    ADD COLUMN human_locked_at TIMESTAMPTZ,
    ADD COLUMN repropose_cooldown_until TIMESTAMPTZ,
    ADD COLUMN last_human_override_reason TEXT NOT NULL DEFAULT '',
    ADD COLUMN last_human_override_by TEXT,
    ADD COLUMN last_human_override_at TIMESTAMPTZ;

ALTER TABLE test_specs
    ADD CONSTRAINT chk_test_specs_human_lock_consistency CHECK (
        NOT human_locked
        OR (human_locked_by IS NOT NULL AND length(trim(human_locked_by)) > 0 AND human_locked_at IS NOT NULL)
    );

CREATE INDEX idx_test_specs_org_repo_human_locked
    ON test_specs (org_id, repo_id)
    WHERE human_locked = true;

-- 4. Link llm_usage_events optionally to test_spec_id so pr_relevance_judge calls
-- (which run before quarantine_records exist) can be correlated cleanly with downstream
-- Layer 3 human approval/rejection/revert decisions.
ALTER TABLE llm_usage_events
    ADD COLUMN test_spec_id UUID,
    ADD CONSTRAINT fk_llm_usage_events_org_spec
        FOREIGN KEY (org_id, test_spec_id) REFERENCES test_specs(org_id, id) ON DELETE RESTRICT;

CREATE INDEX idx_llm_usage_events_org_spec_created
    ON llm_usage_events (org_id, test_spec_id, created_at DESC)
    WHERE test_spec_id IS NOT NULL;

-- 5. Pre-computed Shadow ROI and Autonomy rollup counters on analytics_daily_repo_metrics:
ALTER TABLE analytics_daily_repo_metrics
    ADD COLUMN shadow_runs_total INTEGER NOT NULL DEFAULT 0 CHECK (shadow_runs_total >= 0),
    ADD COLUMN shadow_runs_would_unblock INTEGER NOT NULL DEFAULT 0 CHECK (shadow_runs_would_unblock >= 0),
    ADD COLUMN shadow_masked_known_failures INTEGER NOT NULL DEFAULT 0 CHECK (shadow_masked_known_failures >= 0),
    ADD COLUMN shadow_skipped_would_count INTEGER NOT NULL DEFAULT 0 CHECK (shadow_skipped_would_count >= 0),
    ADD COLUMN shadow_drift_unevaluated_count INTEGER NOT NULL DEFAULT 0 CHECK (shadow_drift_unevaluated_count >= 0),
    ADD COLUMN auto_quarantines_activated INTEGER NOT NULL DEFAULT 0 CHECK (auto_quarantines_activated >= 0),
    ADD COLUMN auto_quarantines_reverted INTEGER NOT NULL DEFAULT 0 CHECK (auto_quarantines_reverted >= 0),
    ADD COLUMN auto_unquarantines_completed INTEGER NOT NULL DEFAULT 0 CHECK (auto_unquarantines_completed >= 0);

-- 6. llm_human_feedback: Append-only tenant-isolated Layer 3 human-agreement feedback ledger.
-- Records labeled human outcomes (approve, reject, append_signature, escalate_regression, reverted)
-- linked to originating LLM usage metadata (prompt_version, model, verdict, confidence) for
-- online calibration and false-positive revert tracking.
CREATE TABLE llm_human_feedback (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    repo_id UUID NOT NULL,
    quarantine_record_id UUID,
    test_spec_id UUID,
    llm_usage_event_id UUID,
    llm_operation TEXT NOT NULL CHECK (
        llm_operation IN ('drift_judge', 'pr_relevance_judge', 'ui_assistant')
    ),
    model TEXT NOT NULL,
    prompt_version TEXT NOT NULL DEFAULT '',
    llm_verdict TEXT NOT NULL DEFAULT '',
    llm_confidence DOUBLE PRECISION CHECK (
        llm_confidence IS NULL OR (llm_confidence >= 0.0 AND llm_confidence <= 1.0)
    ),
    human_decision TEXT NOT NULL CHECK (
        human_decision IN ('approved', 'rejected', 'append_signature', 'escalate_regression', 'reverted')
    ),
    agreed_with_llm BOOLEAN NOT NULL,
    decided_by_user TEXT NOT NULL CHECK (length(trim(decided_by_user)) > 0),
    decision_surface TEXT NOT NULL DEFAULT 'api' CHECK (
        decision_surface IN ('api', 'web', 'slack')
    ),
    notes TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, id),
    CHECK (length(trim(model)) > 0),
    FOREIGN KEY (org_id, repo_id) REFERENCES repositories(org_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (org_id, quarantine_record_id) REFERENCES quarantine_records(org_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (org_id, test_spec_id) REFERENCES test_specs(org_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (org_id, llm_usage_event_id) REFERENCES llm_usage_events(org_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_llm_human_feedback_org_created
    ON llm_human_feedback (org_id, created_at DESC);

CREATE INDEX idx_llm_human_feedback_org_repo_created
    ON llm_human_feedback (org_id, repo_id, created_at DESC);

CREATE INDEX idx_llm_human_feedback_org_op_model
    ON llm_human_feedback (org_id, llm_operation, model, created_at DESC);

CREATE UNIQUE INDEX uq_llm_human_feedback_org_usage_event
    ON llm_human_feedback (org_id, llm_usage_event_id)
    WHERE llm_usage_event_id IS NOT NULL;

ALTER TABLE llm_human_feedback ENABLE ROW LEVEL SECURITY;
ALTER TABLE llm_human_feedback FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON llm_human_feedback
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

-- Append-only least-privilege grants for non-superuser app_user (no UPDATE or DELETE — Invariant #10).
GRANT SELECT, INSERT ON TABLE llm_human_feedback TO app_user;

-- Update operational analytics reconciliation function to exclude Shadow Mode runs from active
-- CI metrics, exclude reverted automated quarantines from MTTU, and reconcile Slice 6B shadow
-- & autonomy daily rollup columns (Invariant #25).
CREATE OR REPLACE FUNCTION reconcile_analytics_daily_repo_metrics(
    p_from_date DATE DEFAULT NULL,
    p_to_date DATE DEFAULT NULL
)
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_can_bypass_rls BOOLEAN;
    v_rows BIGINT;
BEGIN
    SELECT (r.rolsuper OR r.rolbypassrls)
    INTO v_can_bypass_rls
    FROM pg_roles r
    WHERE r.rolname = current_user;

    IF NOT COALESCE(v_can_bypass_rls, false) THEN
        RAISE EXCEPTION 'reconcile_analytics_daily_repo_metrics requires a role with BYPASSRLS or superuser because source tables enforce FORCE ROW LEVEL SECURITY (current_user=%)', current_user;
    END IF;

    WITH run_outcomes AS (
        SELECT
            tr.org_id,
            tr.repo_id,
            (tr.created_at AT TIME ZONE 'UTC')::date AS bucket_date,
            tr.id AS run_id,
            tr.ci_verdict,
            tr.shadow_mode,
            tr.shadow_verdict,
            COALESCE(COUNT(*) FILTER (WHERE r.effective_outcome = 'QUARANTINED_KNOWN'), 0)::integer AS masked_known,
            COALESCE(COUNT(*) FILTER (WHERE r.effective_outcome = 'QUARANTINED_KNOWN' AND NOT r.shadow_would_skip), 0)::integer AS shadow_soft_fail_masked,
            COALESCE(COUNT(*) FILTER (WHERE r.shadow_would_skip), 0)::integer AS shadow_would_skip_cnt,
            COALESCE(COUNT(*) FILTER (WHERE r.effective_outcome = 'SKIPPED_BY_MANIFEST'), 0)::integer AS skipped_manifest,
            COALESCE(COUNT(*) FILTER (WHERE r.effective_outcome = 'QUARANTINED_DRIFT'), 0)::integer AS drift_cnt,
            COALESCE(COUNT(*) FILTER (WHERE r.effective_outcome = 'QUARANTINED_DRIFT' AND NOT r.shadow_would_skip), 0)::integer AS shadow_drift_uneval,
            COALESCE(COUNT(*) FILTER (WHERE r.effective_outcome IN ('UNQUARANTINED_FAILURE', 'REGRESSION_ESCALATED_FAILURE')), 0)::integer AS unquarantined_fail
        FROM test_runs tr
        LEFT JOIN test_run_results r
          ON r.org_id = tr.org_id AND r.test_run_id = tr.id
        WHERE tr.run_type = 'ci'
          AND tr.rerun_job_id IS NULL
          AND (p_from_date IS NULL OR (tr.created_at AT TIME ZONE 'UTC')::date >= p_from_date)
          AND (p_to_date IS NULL OR (tr.created_at AT TIME ZONE 'UTC')::date <= p_to_date)
        GROUP BY tr.org_id, tr.repo_id, (tr.created_at AT TIME ZONE 'UTC')::date, tr.id, tr.ci_verdict, tr.shadow_mode, tr.shadow_verdict
    ),
    ci_daily AS (
        SELECT
            org_id,
            repo_id,
            bucket_date,
            COUNT(*) FILTER (WHERE NOT shadow_mode)::integer AS ci_runs_total,
            COUNT(*) FILTER (WHERE NOT shadow_mode AND ci_verdict = 'pass' AND (masked_known + skipped_manifest + drift_cnt) > 0)::integer AS ci_runs_unblocked,
            COALESCE(SUM(masked_known) FILTER (WHERE NOT shadow_mode), 0)::integer AS masked_known_failures,
            COALESCE(SUM(skipped_manifest) FILTER (WHERE NOT shadow_mode), 0)::integer AS skipped_by_manifest_count,
            COALESCE(SUM(drift_cnt) FILTER (WHERE NOT shadow_mode), 0)::integer AS drift_detected_count,
            COALESCE(SUM(unquarantined_fail) FILTER (WHERE NOT shadow_mode), 0)::integer AS unquarantined_failures_count,
            0::integer AS quarantines_activated,
            0::integer AS quarantines_unquarantined,
            0::integer AS quarantines_retired,
            0::bigint AS unquarantine_duration_seconds_sum,
            COUNT(*) FILTER (WHERE shadow_mode)::integer AS shadow_runs_total,
            COUNT(*) FILTER (WHERE shadow_mode AND ci_verdict = 'fail' AND shadow_verdict = 'pass' AND (shadow_soft_fail_masked + shadow_would_skip_cnt + shadow_drift_uneval) > 0)::integer AS shadow_runs_would_unblock,
            COALESCE(SUM(shadow_soft_fail_masked) FILTER (WHERE shadow_mode), 0)::integer AS shadow_masked_known_failures,
            COALESCE(SUM(shadow_would_skip_cnt) FILTER (WHERE shadow_mode), 0)::integer AS shadow_skipped_would_count,
            COALESCE(SUM(shadow_drift_uneval) FILTER (WHERE shadow_mode), 0)::integer AS shadow_drift_unevaluated_count,
            0::integer AS auto_quarantines_activated,
            0::integer AS auto_quarantines_reverted,
            0::integer AS auto_unquarantines_completed
        FROM run_outcomes
        GROUP BY org_id, repo_id, bucket_date
    ),
    act_daily AS (
        SELECT
            qr.org_id,
            ts.repo_id,
            (qr.quarantined_at AT TIME ZONE 'UTC')::date AS bucket_date,
            0::integer AS ci_runs_total,
            0::integer AS ci_runs_unblocked,
            0::integer AS masked_known_failures,
            0::integer AS skipped_by_manifest_count,
            0::integer AS drift_detected_count,
            0::integer AS unquarantined_failures_count,
            COUNT(*)::integer AS quarantines_activated,
            0::integer AS quarantines_unquarantined,
            0::integer AS quarantines_retired,
            0::bigint AS unquarantine_duration_seconds_sum,
            0::integer AS shadow_runs_total,
            0::integer AS shadow_runs_would_unblock,
            0::integer AS shadow_masked_known_failures,
            0::integer AS shadow_skipped_would_count,
            0::integer AS shadow_drift_unevaluated_count,
            COUNT(*) FILTER (WHERE qr.autonomy_origin = 'policy_engine')::integer AS auto_quarantines_activated,
            0::integer AS auto_quarantines_reverted,
            0::integer AS auto_unquarantines_completed
        FROM quarantine_records qr
        JOIN test_specs ts
          ON ts.org_id = qr.org_id AND ts.id = qr.test_spec_id
        WHERE qr.quarantined_at IS NOT NULL
          AND (p_from_date IS NULL OR (qr.quarantined_at AT TIME ZONE 'UTC')::date >= p_from_date)
          AND (p_to_date IS NULL OR (qr.quarantined_at AT TIME ZONE 'UTC')::date <= p_to_date)
        GROUP BY qr.org_id, ts.repo_id, (qr.quarantined_at AT TIME ZONE 'UTC')::date
    ),
    res_daily AS (
        SELECT
            qr.org_id,
            ts.repo_id,
            (qr.resolved_at AT TIME ZONE 'UTC')::date AS bucket_date,
            0::integer AS ci_runs_total,
            0::integer AS ci_runs_unblocked,
            0::integer AS masked_known_failures,
            0::integer AS skipped_by_manifest_count,
            0::integer AS drift_detected_count,
            0::integer AS unquarantined_failures_count,
            0::integer AS quarantines_activated,
            COUNT(*) FILTER (WHERE qr.status = 'HEALTHY' AND qr.quarantined_at IS NOT NULL AND qr.reverted_at IS NULL)::integer AS quarantines_unquarantined,
            COUNT(*) FILTER (WHERE qr.status = 'RETIRED')::integer AS quarantines_retired,
            COALESCE(
                SUM(
                    GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (qr.resolved_at - qr.quarantined_at)))::bigint)
                ) FILTER (WHERE qr.status = 'HEALTHY' AND qr.quarantined_at IS NOT NULL AND qr.reverted_at IS NULL),
                0
            )::bigint AS unquarantine_duration_seconds_sum,
            0::integer AS shadow_runs_total,
            0::integer AS shadow_runs_would_unblock,
            0::integer AS shadow_masked_known_failures,
            0::integer AS shadow_skipped_would_count,
            0::integer AS shadow_drift_unevaluated_count,
            0::integer AS auto_quarantines_activated,
            COUNT(*) FILTER (WHERE qr.reverted_at IS NOT NULL)::integer AS auto_quarantines_reverted,
            0::integer AS auto_unquarantines_completed
        FROM quarantine_records qr
        JOIN test_specs ts
          ON ts.org_id = qr.org_id AND ts.id = qr.test_spec_id
        WHERE qr.resolved_at IS NOT NULL
          AND (
              (qr.status = 'HEALTHY' AND qr.quarantined_at IS NOT NULL)
              OR qr.status = 'RETIRED'
              OR qr.reverted_at IS NOT NULL
          )
          AND (p_from_date IS NULL OR (qr.resolved_at AT TIME ZONE 'UTC')::date >= p_from_date)
          AND (p_to_date IS NULL OR (qr.resolved_at AT TIME ZONE 'UTC')::date <= p_to_date)
        GROUP BY qr.org_id, ts.repo_id, (qr.resolved_at AT TIME ZONE 'UTC')::date
    ),
    auto_unq_daily AS (
        SELECT
            de.org_id,
            ts.repo_id,
            (de.occurred_at AT TIME ZONE 'UTC')::date AS bucket_date,
            0::integer AS ci_runs_total,
            0::integer AS ci_runs_unblocked,
            0::integer AS masked_known_failures,
            0::integer AS skipped_by_manifest_count,
            0::integer AS drift_detected_count,
            0::integer AS unquarantined_failures_count,
            0::integer AS quarantines_activated,
            0::integer AS quarantines_unquarantined,
            0::integer AS quarantines_retired,
            0::bigint AS unquarantine_duration_seconds_sum,
            0::integer AS shadow_runs_total,
            0::integer AS shadow_runs_would_unblock,
            0::integer AS shadow_masked_known_failures,
            0::integer AS shadow_skipped_would_count,
            0::integer AS shadow_drift_unevaluated_count,
            0::integer AS auto_quarantines_activated,
            0::integer AS auto_quarantines_reverted,
            COUNT(*)::integer AS auto_unquarantines_completed
        FROM domain_events de
        JOIN quarantine_records qr
          ON qr.org_id = de.org_id AND qr.id = de.aggregate_id
        JOIN test_specs ts
          ON ts.org_id = qr.org_id AND ts.id = qr.test_spec_id
        WHERE de.event_type = 'quarantine.unquarantined'
          AND COALESCE((de.payload->>'auto_unquarantine')::boolean, false) = true
          AND (p_from_date IS NULL OR (de.occurred_at AT TIME ZONE 'UTC')::date >= p_from_date)
          AND (p_to_date IS NULL OR (de.occurred_at AT TIME ZONE 'UTC')::date <= p_to_date)
        GROUP BY de.org_id, ts.repo_id, (de.occurred_at AT TIME ZONE 'UTC')::date
    ),
    combined AS (
        SELECT
            org_id,
            repo_id,
            bucket_date,
            SUM(ci_runs_total)::integer AS ci_runs_total,
            SUM(ci_runs_unblocked)::integer AS ci_runs_unblocked,
            SUM(masked_known_failures)::integer AS masked_known_failures,
            SUM(skipped_by_manifest_count)::integer AS skipped_by_manifest_count,
            SUM(drift_detected_count)::integer AS drift_detected_count,
            SUM(unquarantined_failures_count)::integer AS unquarantined_failures_count,
            SUM(quarantines_activated)::integer AS quarantines_activated,
            SUM(quarantines_unquarantined)::integer AS quarantines_unquarantined,
            SUM(quarantines_retired)::integer AS quarantines_retired,
            SUM(unquarantine_duration_seconds_sum)::bigint AS unquarantine_duration_seconds_sum,
            SUM(shadow_runs_total)::integer AS shadow_runs_total,
            SUM(shadow_runs_would_unblock)::integer AS shadow_runs_would_unblock,
            SUM(shadow_masked_known_failures)::integer AS shadow_masked_known_failures,
            SUM(shadow_skipped_would_count)::integer AS shadow_skipped_would_count,
            SUM(shadow_drift_unevaluated_count)::integer AS shadow_drift_unevaluated_count,
            SUM(auto_quarantines_activated)::integer AS auto_quarantines_activated,
            SUM(auto_quarantines_reverted)::integer AS auto_quarantines_reverted,
            SUM(auto_unquarantines_completed)::integer AS auto_unquarantines_completed
        FROM (
            SELECT * FROM ci_daily
            UNION ALL
            SELECT * FROM act_daily
            UNION ALL
            SELECT * FROM res_daily
            UNION ALL
            SELECT * FROM auto_unq_daily
        ) all_sources
        GROUP BY org_id, repo_id, bucket_date
    )
    INSERT INTO analytics_daily_repo_metrics (
        org_id,
        repo_id,
        bucket_date,
        ci_runs_total,
        ci_runs_unblocked,
        masked_known_failures,
        skipped_by_manifest_count,
        drift_detected_count,
        unquarantined_failures_count,
        quarantines_activated,
        quarantines_unquarantined,
        quarantines_retired,
        unquarantine_duration_seconds_sum,
        shadow_runs_total,
        shadow_runs_would_unblock,
        shadow_masked_known_failures,
        shadow_skipped_would_count,
        shadow_drift_unevaluated_count,
        auto_quarantines_activated,
        auto_quarantines_reverted,
        auto_unquarantines_completed
    )
    SELECT
        org_id,
        repo_id,
        bucket_date,
        ci_runs_total,
        ci_runs_unblocked,
        masked_known_failures,
        skipped_by_manifest_count,
        drift_detected_count,
        unquarantined_failures_count,
        quarantines_activated,
        quarantines_unquarantined,
        quarantines_retired,
        unquarantine_duration_seconds_sum,
        shadow_runs_total,
        shadow_runs_would_unblock,
        shadow_masked_known_failures,
        shadow_skipped_would_count,
        shadow_drift_unevaluated_count,
        auto_quarantines_activated,
        auto_quarantines_reverted,
        auto_unquarantines_completed
    FROM combined
    ON CONFLICT (org_id, repo_id, bucket_date) DO UPDATE SET
        ci_runs_total = EXCLUDED.ci_runs_total,
        ci_runs_unblocked = EXCLUDED.ci_runs_unblocked,
        masked_known_failures = EXCLUDED.masked_known_failures,
        skipped_by_manifest_count = EXCLUDED.skipped_by_manifest_count,
        drift_detected_count = EXCLUDED.drift_detected_count,
        unquarantined_failures_count = EXCLUDED.unquarantined_failures_count,
        quarantines_activated = EXCLUDED.quarantines_activated,
        quarantines_unquarantined = EXCLUDED.quarantines_unquarantined,
        quarantines_retired = EXCLUDED.quarantines_retired,
        unquarantine_duration_seconds_sum = EXCLUDED.unquarantine_duration_seconds_sum,
        shadow_runs_total = EXCLUDED.shadow_runs_total,
        shadow_runs_would_unblock = EXCLUDED.shadow_runs_would_unblock,
        shadow_masked_known_failures = EXCLUDED.shadow_masked_known_failures,
        shadow_skipped_would_count = EXCLUDED.shadow_skipped_would_count,
        shadow_drift_unevaluated_count = EXCLUDED.shadow_drift_unevaluated_count,
        auto_quarantines_activated = EXCLUDED.auto_quarantines_activated,
        auto_quarantines_reverted = EXCLUDED.auto_quarantines_reverted,
        auto_unquarantines_completed = EXCLUDED.auto_unquarantines_completed,
        updated_at = now();

    GET DIAGNOSTICS v_rows = ROW_COUNT;
    RETURN v_rows;
END;
$$;

REVOKE ALL ON FUNCTION reconcile_analytics_daily_repo_metrics(DATE, DATE) FROM PUBLIC;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM llm_human_feedback) THEN
        RAISE EXCEPTION 'Refusing destructive rollback of 00015: llm_human_feedback contains audit records; archive history before rolling back';
    END IF;
END
$$;

DROP TABLE IF EXISTS llm_human_feedback;

ALTER TABLE analytics_daily_repo_metrics
    DROP COLUMN IF EXISTS auto_unquarantines_completed,
    DROP COLUMN IF EXISTS auto_quarantines_reverted,
    DROP COLUMN IF EXISTS auto_quarantines_activated,
    DROP COLUMN IF EXISTS shadow_drift_unevaluated_count,
    DROP COLUMN IF EXISTS shadow_skipped_would_count,
    DROP COLUMN IF EXISTS shadow_masked_known_failures,
    DROP COLUMN IF EXISTS shadow_runs_would_unblock,
    DROP COLUMN IF EXISTS shadow_runs_total;

DROP INDEX IF EXISTS idx_llm_usage_events_org_spec_created;
ALTER TABLE llm_usage_events
    DROP CONSTRAINT IF EXISTS fk_llm_usage_events_org_spec,
    DROP COLUMN IF EXISTS test_spec_id;

DROP INDEX IF EXISTS idx_test_specs_org_repo_human_locked;
ALTER TABLE test_specs
    DROP CONSTRAINT IF EXISTS chk_test_specs_human_lock_consistency,
    DROP COLUMN IF EXISTS last_human_override_at,
    DROP COLUMN IF EXISTS last_human_override_by,
    DROP COLUMN IF EXISTS last_human_override_reason,
    DROP COLUMN IF EXISTS repropose_cooldown_until,
    DROP COLUMN IF EXISTS human_locked_at,
    DROP COLUMN IF EXISTS human_locked_by,
    DROP COLUMN IF EXISTS human_lock_reason,
    DROP COLUMN IF EXISTS human_locked;

ALTER TABLE drift_incidents
    DROP CONSTRAINT IF EXISTS fk_drift_incidents_org_llm_usage,
    DROP COLUMN IF EXISTS llm_usage_event_id;

DROP INDEX IF EXISTS idx_quarantine_records_org_auto_active;
ALTER TABLE quarantine_records
    DROP CONSTRAINT IF EXISTS fk_quarantine_records_org_llm_usage,
    DROP CONSTRAINT IF EXISTS chk_quarantine_records_revert_consistency,
    DROP COLUMN IF EXISTS revert_reason,
    DROP COLUMN IF EXISTS reverted_at,
    DROP COLUMN IF EXISTS reverted_by_user,
    DROP COLUMN IF EXISTS llm_usage_event_id,
    DROP COLUMN IF EXISTS autonomy_origin;

ALTER TABLE test_run_results
    DROP COLUMN IF EXISTS shadow_would_skip;

ALTER TABLE test_runs
    DROP CONSTRAINT IF EXISTS chk_test_runs_shadow_verdict_consistency,
    DROP COLUMN IF EXISTS shadow_verdict,
    DROP COLUMN IF EXISTS shadow_mode;

-- Restore migration 00011 reconcile_analytics_daily_repo_metrics definition so post-rollback
-- reconciliation remains fully functional without referencing dropped Slice 6B columns.
CREATE OR REPLACE FUNCTION reconcile_analytics_daily_repo_metrics(
    p_from_date DATE DEFAULT NULL,
    p_to_date DATE DEFAULT NULL
)
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_can_bypass_rls BOOLEAN;
    v_rows BIGINT;
BEGIN
    SELECT (r.rolsuper OR r.rolbypassrls)
    INTO v_can_bypass_rls
    FROM pg_roles r
    WHERE r.rolname = current_user;

    IF NOT COALESCE(v_can_bypass_rls, false) THEN
        RAISE EXCEPTION 'reconcile_analytics_daily_repo_metrics requires a role with BYPASSRLS or superuser because source tables enforce FORCE ROW LEVEL SECURITY (current_user=%)', current_user;
    END IF;

    WITH run_outcomes AS (
        SELECT
            tr.org_id,
            tr.repo_id,
            (tr.created_at AT TIME ZONE 'UTC')::date AS bucket_date,
            tr.id AS run_id,
            tr.ci_verdict,
            COALESCE(COUNT(*) FILTER (WHERE r.effective_outcome = 'QUARANTINED_KNOWN'), 0)::integer AS masked_known,
            COALESCE(COUNT(*) FILTER (WHERE r.effective_outcome = 'SKIPPED_BY_MANIFEST'), 0)::integer AS skipped_manifest,
            COALESCE(COUNT(*) FILTER (WHERE r.effective_outcome = 'QUARANTINED_DRIFT'), 0)::integer AS drift_cnt,
            COALESCE(COUNT(*) FILTER (WHERE r.effective_outcome IN ('UNQUARANTINED_FAILURE', 'REGRESSION_ESCALATED_FAILURE')), 0)::integer AS unquarantined_fail
        FROM test_runs tr
        LEFT JOIN test_run_results r
          ON r.org_id = tr.org_id AND r.test_run_id = tr.id
        WHERE tr.run_type = 'ci'
          AND tr.rerun_job_id IS NULL
          AND (p_from_date IS NULL OR (tr.created_at AT TIME ZONE 'UTC')::date >= p_from_date)
          AND (p_to_date IS NULL OR (tr.created_at AT TIME ZONE 'UTC')::date <= p_to_date)
        GROUP BY tr.org_id, tr.repo_id, (tr.created_at AT TIME ZONE 'UTC')::date, tr.id, tr.ci_verdict
    ),
    ci_daily AS (
        SELECT
            org_id,
            repo_id,
            bucket_date,
            COUNT(*)::integer AS ci_runs_total,
            COUNT(*) FILTER (WHERE ci_verdict = 'pass' AND (masked_known + skipped_manifest + drift_cnt) > 0)::integer AS ci_runs_unblocked,
            COALESCE(SUM(masked_known), 0)::integer AS masked_known_failures,
            COALESCE(SUM(skipped_manifest), 0)::integer AS skipped_by_manifest_count,
            COALESCE(SUM(drift_cnt), 0)::integer AS drift_detected_count,
            COALESCE(SUM(unquarantined_fail), 0)::integer AS unquarantined_failures_count,
            0::integer AS quarantines_activated,
            0::integer AS quarantines_unquarantined,
            0::integer AS quarantines_retired,
            0::bigint AS unquarantine_duration_seconds_sum
        FROM run_outcomes
        GROUP BY org_id, repo_id, bucket_date
    ),
    act_daily AS (
        SELECT
            qr.org_id,
            ts.repo_id,
            (qr.quarantined_at AT TIME ZONE 'UTC')::date AS bucket_date,
            0::integer AS ci_runs_total,
            0::integer AS ci_runs_unblocked,
            0::integer AS masked_known_failures,
            0::integer AS skipped_by_manifest_count,
            0::integer AS drift_detected_count,
            0::integer AS unquarantined_failures_count,
            COUNT(*)::integer AS quarantines_activated,
            0::integer AS quarantines_unquarantined,
            0::integer AS quarantines_retired,
            0::bigint AS unquarantine_duration_seconds_sum
        FROM quarantine_records qr
        JOIN test_specs ts
          ON ts.org_id = qr.org_id AND ts.id = qr.test_spec_id
        WHERE qr.quarantined_at IS NOT NULL
          AND (p_from_date IS NULL OR (qr.quarantined_at AT TIME ZONE 'UTC')::date >= p_from_date)
          AND (p_to_date IS NULL OR (qr.quarantined_at AT TIME ZONE 'UTC')::date <= p_to_date)
        GROUP BY qr.org_id, ts.repo_id, (qr.quarantined_at AT TIME ZONE 'UTC')::date
    ),
    res_daily AS (
        SELECT
            qr.org_id,
            ts.repo_id,
            (qr.resolved_at AT TIME ZONE 'UTC')::date AS bucket_date,
            0::integer AS ci_runs_total,
            0::integer AS ci_runs_unblocked,
            0::integer AS masked_known_failures,
            0::integer AS skipped_by_manifest_count,
            0::integer AS drift_detected_count,
            0::integer AS unquarantined_failures_count,
            0::integer AS quarantines_activated,
            COUNT(*) FILTER (WHERE qr.status = 'HEALTHY' AND qr.quarantined_at IS NOT NULL)::integer AS quarantines_unquarantined,
            COUNT(*) FILTER (WHERE qr.status = 'RETIRED')::integer AS quarantines_retired,
            COALESCE(
                SUM(
                    GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (qr.resolved_at - qr.quarantined_at)))::bigint)
                ) FILTER (WHERE qr.status = 'HEALTHY' AND qr.quarantined_at IS NOT NULL),
                0
            )::bigint AS unquarantine_duration_seconds_sum
        FROM quarantine_records qr
        JOIN test_specs ts
          ON ts.org_id = qr.org_id AND ts.id = qr.test_spec_id
        WHERE qr.resolved_at IS NOT NULL
          AND (
              (qr.status = 'HEALTHY' AND qr.quarantined_at IS NOT NULL)
              OR qr.status = 'RETIRED'
          )
          AND (p_from_date IS NULL OR (qr.resolved_at AT TIME ZONE 'UTC')::date >= p_from_date)
          AND (p_to_date IS NULL OR (qr.resolved_at AT TIME ZONE 'UTC')::date <= p_to_date)
        GROUP BY qr.org_id, ts.repo_id, (qr.resolved_at AT TIME ZONE 'UTC')::date
    ),
    combined AS (
        SELECT
            org_id,
            repo_id,
            bucket_date,
            SUM(ci_runs_total)::integer AS ci_runs_total,
            SUM(ci_runs_unblocked)::integer AS ci_runs_unblocked,
            SUM(masked_known_failures)::integer AS masked_known_failures,
            SUM(skipped_by_manifest_count)::integer AS skipped_by_manifest_count,
            SUM(drift_detected_count)::integer AS drift_detected_count,
            SUM(unquarantined_failures_count)::integer AS unquarantined_failures_count,
            SUM(quarantines_activated)::integer AS quarantines_activated,
            SUM(quarantines_unquarantined)::integer AS quarantines_unquarantined,
            SUM(quarantines_retired)::integer AS quarantines_retired,
            SUM(unquarantine_duration_seconds_sum)::bigint AS unquarantine_duration_seconds_sum
        FROM (
            SELECT * FROM ci_daily
            UNION ALL
            SELECT * FROM act_daily
            UNION ALL
            SELECT * FROM res_daily
        ) all_sources
        GROUP BY org_id, repo_id, bucket_date
    )
    INSERT INTO analytics_daily_repo_metrics (
        org_id,
        repo_id,
        bucket_date,
        ci_runs_total,
        ci_runs_unblocked,
        masked_known_failures,
        skipped_by_manifest_count,
        drift_detected_count,
        unquarantined_failures_count,
        quarantines_activated,
        quarantines_unquarantined,
        quarantines_retired,
        unquarantine_duration_seconds_sum
    )
    SELECT
        org_id,
        repo_id,
        bucket_date,
        ci_runs_total,
        ci_runs_unblocked,
        masked_known_failures,
        skipped_by_manifest_count,
        drift_detected_count,
        unquarantined_failures_count,
        quarantines_activated,
        quarantines_unquarantined,
        quarantines_retired,
        unquarantine_duration_seconds_sum
    FROM combined
    ON CONFLICT (org_id, repo_id, bucket_date) DO UPDATE SET
        ci_runs_total = EXCLUDED.ci_runs_total,
        ci_runs_unblocked = EXCLUDED.ci_runs_unblocked,
        masked_known_failures = EXCLUDED.masked_known_failures,
        skipped_by_manifest_count = EXCLUDED.skipped_by_manifest_count,
        drift_detected_count = EXCLUDED.drift_detected_count,
        unquarantined_failures_count = EXCLUDED.unquarantined_failures_count,
        quarantines_activated = EXCLUDED.quarantines_activated,
        quarantines_unquarantined = EXCLUDED.quarantines_unquarantined,
        quarantines_retired = EXCLUDED.quarantines_retired,
        unquarantine_duration_seconds_sum = EXCLUDED.unquarantine_duration_seconds_sum,
        updated_at = now();

    GET DIAGNOSTICS v_rows = ROW_COUNT;
    RETURN v_rows;
END;
$$;

REVOKE ALL ON FUNCTION reconcile_analytics_daily_repo_metrics(DATE, DATE) FROM PUBLIC;
-- +goose StatementEnd
