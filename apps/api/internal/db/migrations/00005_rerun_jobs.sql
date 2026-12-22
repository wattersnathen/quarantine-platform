-- +goose Up
-- +goose StatementBegin

-- Dedicated schema for River Postgres-native transactional job queue tables.
-- River schema migrations are applied by db.MigrateUp (migration/owner role)
-- via rivermigrate, followed by least-privilege grants to app_user.
CREATE SCHEMA IF NOT EXISTS river;

-- 1. rerun_jobs: Deliberate Heartbeat, Burn-In, and Diagnostic re-run orchestration records.
-- Invariant #1: org_id + ENABLE/FORCE ROW LEVEL SECURITY.
-- Invariant #5: org_id-leading composite indexes.
-- Invariant #10: DELETE is omitted from app_user grants to preserve verification audit history.
CREATE TABLE rerun_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    repo_id UUID NOT NULL,
    quarantine_record_id UUID NOT NULL,
    test_spec_id UUID NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('HEARTBEAT', 'BURN_IN', 'DIAGNOSE')),
    trigger_reason TEXT NOT NULL DEFAULT 'manual',
    ref TEXT NOT NULL DEFAULT 'main',
    target_iterations INTEGER NOT NULL CHECK (target_iterations >= 1 AND target_iterations <= 50),
    passed_iterations INTEGER NOT NULL DEFAULT 0 CHECK (passed_iterations >= 0),
    failed_iterations INTEGER NOT NULL DEFAULT 0 CHECK (failed_iterations >= 0),
    github_workflow_run_id TEXT,
    status TEXT NOT NULL DEFAULT 'PENDING' CHECK (
        status IN ('PENDING', 'DISPATCHED', 'RUNNING', 'PASSED', 'FAILED', 'CANCELLED')
    ),
    error_message TEXT NOT NULL DEFAULT '',
    created_by_actor TEXT NOT NULL DEFAULT '',
    dispatched_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, id),
    FOREIGN KEY (org_id, repo_id) REFERENCES repositories(org_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (org_id, quarantine_record_id) REFERENCES quarantine_records(org_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (org_id, test_spec_id) REFERENCES test_specs(org_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_rerun_jobs_org_record_created
    ON rerun_jobs (org_id, quarantine_record_id, created_at DESC);

CREATE INDEX idx_rerun_jobs_org_repo_status
    ON rerun_jobs (org_id, repo_id, status, created_at DESC);

-- Prevent duplicate in-flight HEARTBEAT or BURN_IN runs for the same quarantine record.
CREATE UNIQUE INDEX idx_rerun_jobs_org_record_active_mode
    ON rerun_jobs (org_id, quarantine_record_id, mode)
    WHERE status IN ('PENDING', 'DISPATCHED', 'RUNNING')
      AND mode IN ('HEARTBEAT', 'BURN_IN');

ALTER TABLE rerun_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE rerun_jobs FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON rerun_jobs
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

-- 2. Bind ingested test_runs to an optional originating rerun_job_id (composite tenant FK).
ALTER TABLE test_runs
    ADD COLUMN rerun_job_id UUID;

ALTER TABLE test_runs
    ADD CONSTRAINT fk_test_runs_org_rerun_job
    FOREIGN KEY (org_id, rerun_job_id) REFERENCES rerun_jobs(org_id, id) ON DELETE RESTRICT;

CREATE INDEX idx_test_runs_org_rerun_job
    ON test_runs (org_id, rerun_job_id)
    WHERE rerun_job_id IS NOT NULL;

-- 3. Heartbeat confirmation & consecutive-pass recovery tracking on quarantine_records.
ALTER TABLE quarantine_records
    ADD COLUMN last_confirmed_at TIMESTAMPTZ,
    ADD COLUMN consecutive_passes INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_passes >= 0);

-- 4. Repository re-run dispatch defaults (zero-config Day 1: main + quarantine-rerun.yml).
ALTER TABLE repositories
    ADD COLUMN default_branch TEXT NOT NULL DEFAULT 'main',
    ADD COLUMN rerun_workflow_file TEXT NOT NULL DEFAULT 'quarantine-rerun.yml';

-- 5. Narrow SECURITY DEFINER discovery helper for River periodic sweeps.
-- Returns ONLY organization UUIDs (zero tenant data) so periodic workers can iterate orgs
-- and enter tenant.WithTenantTx (with FORCE ROW LEVEL SECURITY) for every domain query.
CREATE OR REPLACE FUNCTION river_list_org_ids()
RETURNS SETOF UUID
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT o.id
    FROM organizations o
    ORDER BY o.created_at ASC;
$$;

REVOKE ALL ON FUNCTION river_list_org_ids() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION river_list_org_ids() TO app_user;

-- Least-privilege grants for app_user: SELECT, INSERT, UPDATE on rerun_jobs (no DELETE).
GRANT SELECT, INSERT, UPDATE ON TABLE rerun_jobs TO app_user;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP FUNCTION IF EXISTS river_list_org_ids();

ALTER TABLE repositories
    DROP COLUMN IF EXISTS rerun_workflow_file,
    DROP COLUMN IF EXISTS default_branch;

ALTER TABLE quarantine_records
    DROP COLUMN IF EXISTS consecutive_passes,
    DROP COLUMN IF EXISTS last_confirmed_at;

DROP INDEX IF EXISTS idx_test_runs_org_rerun_job;
ALTER TABLE test_runs
    DROP CONSTRAINT IF EXISTS fk_test_runs_org_rerun_job,
    DROP COLUMN IF EXISTS rerun_job_id;

DROP TABLE IF EXISTS rerun_jobs;
-- +goose StatementEnd
