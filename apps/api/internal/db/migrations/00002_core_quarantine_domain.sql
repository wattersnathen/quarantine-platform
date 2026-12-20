-- +goose Up
-- +goose StatementBegin

-- 1. test_specs: Canonical tracked test specifications per tenant & repository.
-- Server computes test_key authoritatively; clients never supply authoritative test_key.
CREATE TABLE test_specs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    repo_id UUID NOT NULL,
    test_key TEXT NOT NULL,
    suite TEXT NOT NULL,
    file_path TEXT NOT NULL,
    canonical_name TEXT NOT NULL,
    variant_key TEXT NOT NULL DEFAULT '',
    owner_team TEXT NOT NULL DEFAULT '',
    current_state TEXT NOT NULL DEFAULT 'HEALTHY' CHECK (
        current_state IN (
            'HEALTHY',
            'PROPOSED_QUARANTINE',
            'QUARANTINED',
            'DRIFT_DETECTED',
            'DIAGNOSING',
            'REGRESSION_ESCALATED',
            'CANDIDATE_RECOVERY',
            'PROPOSED_UNQUARANTINE',
            'RETIRED'
        )
    ),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, test_key),
    UNIQUE (org_id, id),
    FOREIGN KEY (org_id, repo_id) REFERENCES repositories(org_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_test_specs_org_repo_state
    ON test_specs (org_id, repo_id, current_state);

-- Hot-path partial index for GET /api/v1/repos/{id}/quarantine-manifest.
CREATE INDEX idx_test_specs_org_repo_active_manifest
    ON test_specs (org_id, repo_id, updated_at DESC)
    WHERE current_state IN (
        'QUARANTINED',
        'DRIFT_DETECTED',
        'DIAGNOSING',
        'CANDIDATE_RECOVERY',
        'PROPOSED_UNQUARANTINE'
    );

ALTER TABLE test_specs ENABLE ROW LEVEL SECURITY;
ALTER TABLE test_specs FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON test_specs
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

-- 2. quarantine_records: Lifecycle history for quarantined test specs.
-- Invariant #10: Quarantine history is never deleted (app_user has no DELETE privilege).
CREATE TABLE quarantine_records (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    test_spec_id UUID NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN (
            'PROPOSED_QUARANTINE',
            'QUARANTINED',
            'DRIFT_DETECTED',
            'DIAGNOSING',
            'REGRESSION_ESCALATED',
            'CANDIDATE_RECOVERY',
            'PROPOSED_UNQUARANTINE',
            'HEALTHY',
            'RETIRED'
        )
    ),
    enforcement_mode TEXT NOT NULL DEFAULT 'soft_fail' CHECK (enforcement_mode IN ('soft_fail', 'skip')),
    reason_summary TEXT NOT NULL,
    owner_handle TEXT NOT NULL DEFAULT '',
    created_by_actor TEXT NOT NULL,
    approved_by_user TEXT,
    masked_ci_hits INTEGER NOT NULL DEFAULT 0 CHECK (masked_ci_hits >= 0),
    sla_due_at TIMESTAMPTZ,
    quarantined_at TIMESTAMPTZ,
    resolved_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, id),
    FOREIGN KEY (org_id, test_spec_id) REFERENCES test_specs(org_id, id) ON DELETE RESTRICT
);

-- At most one active (unresolved) quarantine record per spec per org.
CREATE UNIQUE INDEX idx_quarantine_records_org_spec_active
    ON quarantine_records (org_id, test_spec_id)
    WHERE resolved_at IS NULL;

CREATE INDEX idx_quarantine_records_org_status
    ON quarantine_records (org_id, status, updated_at DESC);

CREATE INDEX idx_quarantine_records_org_sla
    ON quarantine_records (org_id, sla_due_at)
    WHERE resolved_at IS NULL AND sla_due_at IS NOT NULL;

ALTER TABLE quarantine_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE quarantine_records FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON quarantine_records
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

-- 3. failure_signatures: Known Stage 1 structural fingerprints (& future Stage 2 vectors)
-- bound to a quarantine_record.
CREATE TABLE failure_signatures (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    quarantine_record_id UUID NOT NULL,
    structural_hash TEXT NOT NULL,
    error_type TEXT NOT NULL DEFAULT '',
    normalized_message TEXT NOT NULL DEFAULT '',
    stack_anchor JSONB NOT NULL DEFAULT '[]'::jsonb,
    failed_locator TEXT NOT NULL DEFAULT '',
    embedding_1536 vector(1536),
    embedding_model TEXT,
    is_primary BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, quarantine_record_id, structural_hash),
    FOREIGN KEY (org_id, quarantine_record_id) REFERENCES quarantine_records(org_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_failure_signatures_org_record_hash
    ON failure_signatures (org_id, quarantine_record_id, structural_hash);

ALTER TABLE failure_signatures ENABLE ROW LEVEL SECURITY;
ALTER TABLE failure_signatures FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON failure_signatures
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

-- 4. test_runs: Ingested CI / re-run execution records with authoritative ci_verdict
-- and resolved_policy provenance snapshot (Invariants #6 & #7).
CREATE TABLE test_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    repo_id UUID NOT NULL,
    run_type TEXT NOT NULL DEFAULT 'ci' CHECK (run_type IN ('ci', 'quarantine_rerun', 'burn_in', 'diagnose')),
    github_run_id TEXT,
    branch TEXT NOT NULL DEFAULT '',
    commit_sha TEXT NOT NULL DEFAULT '',
    pr_number INTEGER,
    manifest_version TEXT,
    ci_verdict TEXT NOT NULL CHECK (ci_verdict IN ('pass', 'fail')),
    resolved_policy JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, id),
    FOREIGN KEY (org_id, repo_id) REFERENCES repositories(org_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_test_runs_org_repo_created
    ON test_runs (org_id, repo_id, created_at DESC);

ALTER TABLE test_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE test_runs FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON test_runs
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

-- 5. test_run_results: Per-spec observations & server-evaluated effective outcomes.
CREATE TABLE test_run_results (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    test_run_id UUID NOT NULL,
    test_spec_id UUID NOT NULL,
    raw_outcome TEXT NOT NULL CHECK (
        raw_outcome IN ('passed', 'failed', 'skipped', 'skipped_by_manifest', 'timed_out', 'interrupted', 'flaky')
    ),
    effective_outcome TEXT NOT NULL CHECK (
        effective_outcome IN (
            'PASSED',
            'SKIPPED',
            'SKIPPED_BY_MANIFEST',
            'QUARANTINED_KNOWN',
            'QUARANTINED_DRIFT',
            'UNQUARANTINED_FAILURE',
            'REGRESSION_ESCALATED_FAILURE'
        )
    ),
    structural_hash TEXT,
    error_type TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    stack_trace TEXT NOT NULL DEFAULT '',
    failed_locator TEXT NOT NULL DEFAULT '',
    artifact_urls JSONB NOT NULL DEFAULT '[]'::jsonb,
    diagnostic_context JSONB NOT NULL DEFAULT '{}'::jsonb,
    duration_ms INTEGER NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
    retry_count INTEGER NOT NULL DEFAULT 0 CHECK (retry_count >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (org_id, test_run_id) REFERENCES test_runs(org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, test_spec_id) REFERENCES test_specs(org_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_test_run_results_org_run
    ON test_run_results (org_id, test_run_id);

CREATE INDEX idx_test_run_results_org_spec_created
    ON test_run_results (org_id, test_spec_id, created_at DESC);

ALTER TABLE test_run_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE test_run_results FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON test_run_results
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

-- 6. domain_events: Append-only immutable audit log written atomically with state mutations.
CREATE TABLE domain_events (
    seq BIGSERIAL PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    event_id UUID NOT NULL DEFAULT gen_random_uuid() UNIQUE,
    event_type TEXT NOT NULL,
    aggregate_id UUID NOT NULL,
    actor_id TEXT NOT NULL DEFAULT '',
    actor_type TEXT NOT NULL DEFAULT '',
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_domain_events_org_seq
    ON domain_events (org_id, seq DESC);

CREATE INDEX idx_domain_events_org_aggregate
    ON domain_events (org_id, aggregate_id, seq DESC);

CREATE INDEX idx_domain_events_org_type
    ON domain_events (org_id, event_type, occurred_at DESC);

ALTER TABLE domain_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE domain_events FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON domain_events
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

-- 7. quarantine_manifest_snapshots: Immutable server-issued skip directive snapshots.
-- Allows POST /api/v1/ingest/runs to verify that skipped_by_manifest observations
-- actually belonged to the exact manifest_version issued for (org_id, repo_id),
-- even if quarantines change between manifest fetch and run ingestion (Invariant #6).
CREATE TABLE quarantine_manifest_snapshots (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    repo_id UUID NOT NULL,
    manifest_version TEXT NOT NULL,
    spec_keys JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, repo_id, manifest_version),
    FOREIGN KEY (org_id, repo_id) REFERENCES repositories(org_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_manifest_snapshots_org_repo_version
    ON quarantine_manifest_snapshots (org_id, repo_id, manifest_version);

ALTER TABLE quarantine_manifest_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE quarantine_manifest_snapshots FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON quarantine_manifest_snapshots
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

-- Least-privilege grants for non-superuser app_user.
-- Note: DELETE is intentionally omitted on quarantine_records, failure_signatures,
-- test_runs, test_run_results, domain_events, and quarantine_manifest_snapshots
-- to reinforce Invariant #10 at DB level.
GRANT SELECT, INSERT, UPDATE ON TABLE test_specs, quarantine_records, failure_signatures TO app_user;
GRANT SELECT, INSERT ON TABLE test_runs, test_run_results, domain_events, quarantine_manifest_snapshots TO app_user;
GRANT USAGE, SELECT ON SEQUENCE domain_events_seq_seq TO app_user;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS quarantine_manifest_snapshots;
DROP TABLE IF EXISTS domain_events;
DROP TABLE IF EXISTS test_run_results;
DROP TABLE IF EXISTS test_runs;
DROP TABLE IF EXISTS failure_signatures;
DROP TABLE IF EXISTS quarantine_records;
DROP TABLE IF EXISTS test_specs;
-- +goose StatementEnd
