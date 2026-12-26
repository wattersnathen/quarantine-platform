-- +goose Up
-- +goose StatementBegin

-- Slice 3B: Rename resilience audit trail, GitHub webhook integration support,
-- and first-class fix_pr_url tracking on quarantine_records for PR-merge -> Burn-In automation.
-- Invariants #1 (org_id + FORCE RLS), #5 (org_id-leading indexes), #10 (no DELETE on history).

-- 1. Extend integration_configs and processed_webhook_events provider constraints to include 'github'.
ALTER TABLE integration_configs
    DROP CONSTRAINT IF EXISTS integration_configs_provider_check,
    ADD CONSTRAINT integration_configs_provider_check CHECK (provider IN ('slack', 'jira', 'github'));

ALTER TABLE processed_webhook_events
    DROP CONSTRAINT IF EXISTS processed_webhook_events_provider_check,
    ADD CONSTRAINT processed_webhook_events_provider_check CHECK (provider IN ('jira', 'slack', 'github'));

-- 2. Track linked fix PR URL directly on quarantine_records (appended at end to preserve catalog order).
ALTER TABLE quarantine_records
    ADD COLUMN fix_pr_url TEXT NOT NULL DEFAULT '';

CREATE INDEX idx_quarantine_records_org_fix_pr
    ON quarantine_records (org_id, fix_pr_url)
    WHERE resolved_at IS NULL AND fix_pr_url <> '';

-- Backfill fix_pr_url on active quarantine records from their latest resolved link_fix_pr drift incident,
-- canonicalizing trailing slashes and leading zeros on PR numbers (e.g. /pull/0042/ -> /pull/42)
-- so webhook lookups match consistently.
UPDATE quarantine_records qr
SET fix_pr_url = regexp_replace(
    RTRIM(sub.fix_pr_url, '/'),
    '/pull/0+([1-9][0-9]*)$',
    '/pull/\1',
    'i'
)
FROM (
    SELECT DISTINCT ON (org_id, quarantine_record_id)
        org_id,
        quarantine_record_id,
        fix_pr_url
    FROM drift_incidents
    WHERE resolution_action = 'link_fix_pr'
      AND fix_pr_url <> ''
    ORDER BY org_id, quarantine_record_id, resolved_at DESC NULLS LAST, created_at DESC
) sub
WHERE qr.org_id = sub.org_id
  AND qr.id = sub.quarantine_record_id
  AND qr.resolved_at IS NULL
  AND qr.fix_pr_url = '';

-- 3. org_id-leading file_path index on test_specs for rename migration and PR-touch lookups.
CREATE INDEX idx_test_specs_org_repo_file_path
    ON test_specs (org_id, repo_id, file_path);

-- 4. test_spec_renames: Immutable audit log of server-authoritative file_path + test_key migrations.
-- Invariant #1: org_id + ENABLE/FORCE ROW LEVEL SECURITY.
-- Invariant #10: Append-only (SELECT, INSERT only for app_user; never deleted).
CREATE TABLE test_spec_renames (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    repo_id UUID NOT NULL,
    test_spec_id UUID NOT NULL,
    superseded_spec_id UUID,
    old_file_path TEXT NOT NULL,
    new_file_path TEXT NOT NULL,
    old_test_key TEXT NOT NULL,
    new_test_key TEXT NOT NULL,
    commit_sha TEXT NOT NULL DEFAULT '',
    pr_number INTEGER,
    source TEXT NOT NULL CHECK (source IN ('github_webhook', 'git_diff_cli', 'api')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, id),
    FOREIGN KEY (org_id, repo_id) REFERENCES repositories(org_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (org_id, test_spec_id) REFERENCES test_specs(org_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (org_id, superseded_spec_id) REFERENCES test_specs(org_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_test_spec_renames_org_repo_created
    ON test_spec_renames (org_id, repo_id, created_at DESC);

CREATE INDEX idx_test_spec_renames_org_spec_created
    ON test_spec_renames (org_id, test_spec_id, created_at DESC);

ALTER TABLE test_spec_renames ENABLE ROW LEVEL SECURITY;
ALTER TABLE test_spec_renames FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON test_spec_renames
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

-- Least-privilege grants for non-superuser app_user (append-only: no UPDATE/DELETE).
GRANT SELECT, INSERT ON TABLE test_spec_renames TO app_user;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- Explicit rollback boundary: once GitHub integration/webhook deliveries or test_spec_renames
-- audit rows exist, downgrading 00010 is NOT state-preserving because test_specs.file_path /
-- test_key mutations remain in effect and dropping test_spec_renames would erase audit history.
-- Fail loudly with an explicit reconciliation guard if accepted data is present.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM integration_configs WHERE provider = 'github')
       OR EXISTS (SELECT 1 FROM processed_webhook_events WHERE provider = 'github')
       OR EXISTS (SELECT 1 FROM test_spec_renames) THEN
        RAISE EXCEPTION 'migration 00010 cannot be downgraded while github integration/webhook rows or test_spec_renames audit history exist; reconcile and archive data first';
    END IF;
END
$$;

DROP TABLE IF EXISTS test_spec_renames;
DROP INDEX IF EXISTS idx_test_specs_org_repo_file_path;
DROP INDEX IF EXISTS idx_quarantine_records_org_fix_pr;

ALTER TABLE quarantine_records
    DROP COLUMN IF EXISTS fix_pr_url;

ALTER TABLE processed_webhook_events
    DROP CONSTRAINT IF EXISTS processed_webhook_events_provider_check,
    ADD CONSTRAINT processed_webhook_events_provider_check CHECK (provider IN ('jira', 'slack'));

ALTER TABLE integration_configs
    DROP CONSTRAINT IF EXISTS integration_configs_provider_check,
    ADD CONSTRAINT integration_configs_provider_check CHECK (provider IN ('slack', 'jira'));
-- +goose StatementEnd
