-- +goose Up
-- +goose StatementBegin

-- Slice 3C: Pre-computed multi-tenant daily analytics rollups for executive & team health
-- dashboards (CI noise saved, MTTU, budget utilization, and trend series) so dashboard reads
-- hit org_id-leading rollup indexes instead of full-table scans on test_run_results.
-- Invariants #1 (org_id + FORCE RLS), #5 (org_id-leading indexes), #10 (no DELETE for app_user).

CREATE TABLE analytics_daily_repo_metrics (
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    repo_id UUID NOT NULL,
    bucket_date DATE NOT NULL,
    ci_runs_total INTEGER NOT NULL DEFAULT 0 CHECK (ci_runs_total >= 0),
    ci_runs_unblocked INTEGER NOT NULL DEFAULT 0 CHECK (ci_runs_unblocked >= 0),
    masked_known_failures INTEGER NOT NULL DEFAULT 0 CHECK (masked_known_failures >= 0),
    skipped_by_manifest_count INTEGER NOT NULL DEFAULT 0 CHECK (skipped_by_manifest_count >= 0),
    drift_detected_count INTEGER NOT NULL DEFAULT 0 CHECK (drift_detected_count >= 0),
    unquarantined_failures_count INTEGER NOT NULL DEFAULT 0 CHECK (unquarantined_failures_count >= 0),
    quarantines_activated INTEGER NOT NULL DEFAULT 0 CHECK (quarantines_activated >= 0),
    quarantines_unquarantined INTEGER NOT NULL DEFAULT 0 CHECK (quarantines_unquarantined >= 0),
    quarantines_retired INTEGER NOT NULL DEFAULT 0 CHECK (quarantines_retired >= 0),
    unquarantine_duration_seconds_sum BIGINT NOT NULL DEFAULT 0 CHECK (unquarantine_duration_seconds_sum >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, repo_id, bucket_date),
    FOREIGN KEY (org_id, repo_id) REFERENCES repositories(org_id, id) ON DELETE RESTRICT
);

-- Fast org-wide time-range queries (e.g. GET /api/v1/analytics/overview?days=30).
CREATE INDEX idx_analytics_daily_org_date
    ON analytics_daily_repo_metrics (org_id, bucket_date DESC, repo_id);

-- Fast org-scoped historical resolution index for median MTTU calculations without scanning active records.
CREATE INDEX idx_quarantine_records_org_resolved
    ON quarantine_records (org_id, resolved_at DESC)
    WHERE resolved_at IS NOT NULL;

ALTER TABLE analytics_daily_repo_metrics ENABLE ROW LEVEL SECURITY;
ALTER TABLE analytics_daily_repo_metrics FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON analytics_daily_repo_metrics
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

-- Least-privilege grants for non-superuser app_user (no DELETE to preserve analytics auditability).
GRANT SELECT, INSERT, UPDATE ON TABLE analytics_daily_repo_metrics TO app_user;

-- Idempotent cross-tenant backfill & post-cutover reconciliation function.
-- Because source tables enforce FORCE ROW LEVEL SECURITY, this function fails loudly unless
-- invoked by a migration/admin role with rolsuper or rolbypassrls (preventing silent 0-row
-- backfills) and replaces each bucket with exact canonical totals so re-running after a
-- rolling API cutover or application rollback never double-counts.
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

-- Execute initial cross-tenant historical backfill (fails closed if migration role lacks BYPASSRLS).
SELECT reconcile_analytics_daily_repo_metrics(NULL, NULL);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP FUNCTION IF EXISTS reconcile_analytics_daily_repo_metrics(DATE, DATE);
DROP INDEX IF EXISTS idx_quarantine_records_org_resolved;
DROP TABLE IF EXISTS analytics_daily_repo_metrics;
-- +goose StatementEnd
