-- +goose Up
-- +goose StatementBegin

-- Slice 8A: GitHub App Check Runs & Interactive requested_action Buttons.
-- Invariant #1: org_id + ENABLE/FORCE ROW LEVEL SECURITY.
-- Invariant #5: Every secondary index leads with org_id.
-- Invariant #10: DELETE is omitted from app_user grants to preserve check-run audit history.
-- Invariant #24: Revision-guarded updates and cycle-scoped action_targets prevent stale clicks
--                or out-of-order retries from overwriting newer Check Run state or mutating a newer cycle.

-- 1. github_check_runs: Tracks server-published GitHub App Check Runs and their cycle-scoped
-- interactive action targets (mapped by short <=20-char GitHub requested_action.identifier).
CREATE TABLE github_check_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    repo_id UUID NOT NULL,
    test_run_id UUID NOT NULL,
    head_sha TEXT NOT NULL CHECK (length(trim(head_sha)) > 0),
    check_name TEXT NOT NULL DEFAULT 'Quarantine Platform' CHECK (length(trim(check_name)) > 0),
    github_check_run_id BIGINT NOT NULL DEFAULT 0 CHECK (github_check_run_id >= 0),
    github_html_url TEXT NOT NULL DEFAULT '',
    conclusion TEXT NOT NULL DEFAULT '' CHECK (
        conclusion IN ('', 'success', 'failure', 'neutral', 'action_required')
    ),
    sync_status TEXT NOT NULL DEFAULT 'PENDING' CHECK (
        sync_status IN ('PENDING', 'SYNCED', 'FAILED')
    ),
    sync_error TEXT NOT NULL DEFAULT '',
    revision INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
    published_revision INTEGER NOT NULL DEFAULT 0 CHECK (published_revision >= 0),
    action_targets JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_action_summary TEXT NOT NULL DEFAULT '',
    sync_lease_until TIMESTAMPTZ,
    last_synced_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, id),
    UNIQUE (org_id, test_run_id),
    FOREIGN KEY (org_id, repo_id) REFERENCES repositories(org_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (org_id, test_run_id) REFERENCES test_runs(org_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_github_check_runs_org_repo_created
    ON github_check_runs (org_id, repo_id, created_at DESC);

CREATE UNIQUE INDEX uq_github_check_runs_org_repo_gh_id
    ON github_check_runs (org_id, repo_id, github_check_run_id)
    WHERE github_check_run_id > 0;

ALTER TABLE github_check_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE github_check_runs FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON github_check_runs
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

-- Least-privilege grants for non-superuser app_user (omit DELETE to preserve audit history).
GRANT SELECT, INSERT, UPDATE ON TABLE github_check_runs TO app_user;

-- 2. Extend decision_surface CHECK constraints on approval_requests and llm_human_feedback
-- to record authenticated GitHub Check Run requested_action human decisions.
ALTER TABLE approval_requests
    DROP CONSTRAINT IF EXISTS approval_requests_decision_surface_check,
    ADD CONSTRAINT approval_requests_decision_surface_check CHECK (
        decision_surface IN ('', 'web', 'api', 'slack', 'github_check_run', 'system_ttl', 'auto_burnin')
    );

ALTER TABLE llm_human_feedback
    DROP CONSTRAINT IF EXISTS llm_human_feedback_decision_surface_check,
    ADD CONSTRAINT llm_human_feedback_decision_surface_check CHECK (
        decision_surface IN ('api', 'web', 'slack', 'github_check_run')
    );

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM github_check_runs)
       OR EXISTS (SELECT 1 FROM approval_requests WHERE decision_surface = 'github_check_run')
       OR EXISTS (SELECT 1 FROM llm_human_feedback WHERE decision_surface = 'github_check_run') THEN
        RAISE EXCEPTION 'migration 00016 cannot be downgraded while github_check_runs rows or github_check_run audit surfaces exist; reconcile and archive data first';
    END IF;
END
$$;

ALTER TABLE llm_human_feedback
    DROP CONSTRAINT IF EXISTS llm_human_feedback_decision_surface_check,
    ADD CONSTRAINT llm_human_feedback_decision_surface_check CHECK (
        decision_surface IN ('api', 'web', 'slack')
    );

ALTER TABLE approval_requests
    DROP CONSTRAINT IF EXISTS approval_requests_decision_surface_check,
    ADD CONSTRAINT approval_requests_decision_surface_check CHECK (
        decision_surface IN ('', 'web', 'api', 'slack', 'system_ttl', 'auto_burnin')
    );

DROP TABLE IF EXISTS github_check_runs;
-- +goose StatementEnd
