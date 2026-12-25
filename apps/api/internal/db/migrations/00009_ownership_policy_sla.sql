-- +goose Up
-- +goose StatementBegin

-- Slice 3A: Ownership routing metadata, quarantine.yaml sync provenance,
-- SLA tier escalation state, and default-branch stale-spec retirement tracking.
-- All columns are appended to existing tenant-owned RLS tables (Invariants #1, #5, #10).

-- 1. repositories: Optional checked-in quarantine.yaml sync provenance & last validation error.
ALTER TABLE repositories
    ADD COLUMN quarantine_yaml_sha TEXT NOT NULL DEFAULT '',
    ADD COLUMN quarantine_yaml_synced_at TIMESTAMPTZ,
    ADD COLUMN quarantine_yaml_error TEXT NOT NULL DEFAULT '';

-- 2. test_specs: Ownership resolution source & last observation timestamp on the repo's default branch.
-- Tracking last_seen_on_default_branch_at prevents false retirements of skip-mode specs on PRs.
ALTER TABLE test_specs
    ADD COLUMN owner_source TEXT NOT NULL DEFAULT '' CHECK (
        owner_source IN ('', 'manual', 'codeowners', 'git_blame')
    ),
    ADD COLUMN last_seen_on_default_branch_at TIMESTAMPTZ;

CREATE INDEX idx_test_specs_org_stale_retire
    ON test_specs (org_id, last_seen_on_default_branch_at)
    WHERE current_state = 'QUARANTINED';

-- 3. quarantine_records: Ownership source & idempotent SLA escalation tier state
-- (0 = none, 1 = Owner, 2 = Team, 3 = EM). State-guarded SQL updates
-- (WHERE sla_notified_tier < $target) guarantee at-most-once escalation per tier across replicas.
ALTER TABLE quarantine_records
    ADD COLUMN owner_source TEXT NOT NULL DEFAULT '' CHECK (
        owner_source IN ('', 'manual', 'codeowners', 'git_blame')
    ),
    ADD COLUMN sla_notified_tier SMALLINT NOT NULL DEFAULT 0 CHECK (
        sla_notified_tier >= 0 AND sla_notified_tier <= 3
    ),
    ADD COLUMN sla_last_notified_at TIMESTAMPTZ;

CREATE INDEX idx_quarantine_records_org_sla_tier
    ON quarantine_records (org_id, sla_due_at, sla_notified_tier)
    WHERE resolved_at IS NULL
      AND sla_due_at IS NOT NULL
      AND status IN (
          'QUARANTINED',
          'DRIFT_DETECTED',
          'DIAGNOSING',
          'CANDIDATE_RECOVERY',
          'PROPOSED_UNQUARANTINE'
      );

-- Backfill manual owner_source for existing records that already have an explicit owner_handle.
UPDATE quarantine_records
SET owner_source = 'manual'
WHERE owner_handle <> '' AND owner_source = '';

UPDATE test_specs
SET owner_source = 'manual'
WHERE owner_team <> '' AND owner_source = '';

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS idx_quarantine_records_org_sla_tier;
ALTER TABLE quarantine_records
    DROP COLUMN IF EXISTS sla_last_notified_at,
    DROP COLUMN IF EXISTS sla_notified_tier,
    DROP COLUMN IF EXISTS owner_source;

DROP INDEX IF EXISTS idx_test_specs_org_stale_retire;
ALTER TABLE test_specs
    DROP COLUMN IF EXISTS last_seen_on_default_branch_at,
    DROP COLUMN IF EXISTS owner_source;

ALTER TABLE repositories
    DROP COLUMN IF EXISTS quarantine_yaml_error,
    DROP COLUMN IF EXISTS quarantine_yaml_synced_at,
    DROP COLUMN IF EXISTS quarantine_yaml_sha;
-- +goose StatementEnd
