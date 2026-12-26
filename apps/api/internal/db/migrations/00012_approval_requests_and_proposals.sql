-- +goose Up
-- +goose StatementBegin

-- 1. approval_requests: Unified HITL governance queue for Quarantine Proposals
-- (PROPOSED_QUARANTINE -> QUARANTINED / HEALTHY) and Burn-In Unquarantine Proposals
-- (PROPOSED_UNQUARANTINE -> HEALTHY / QUARANTINED).
-- Invariant #1: org_id + ENABLE/FORCE ROW LEVEL SECURITY.
-- Invariant #5: org_id-leading composite indexes.
-- Invariant #10: DELETE is omitted from app_user grants to preserve approval audit history.
-- Invariant #15: Human approval decisions record decided_by_user (never empty on APPROVED/REJECTED).
-- Invariant #24: recovery_cycle scopes UNQUARANTINE_PROPOSAL to its exact recovery cycle.
CREATE TABLE approval_requests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    repo_id UUID NOT NULL,
    quarantine_record_id UUID NOT NULL,
    test_spec_id UUID NOT NULL,
    request_type TEXT NOT NULL CHECK (
        request_type IN ('QUARANTINE_PROPOSAL', 'UNQUARANTINE_PROPOSAL')
    ),
    proposed_by_actor TEXT NOT NULL,
    proposed_by_actor_type TEXT NOT NULL DEFAULT 'agent' CHECK (
        proposed_by_actor_type IN ('user', 'ci', 'agent', 'system')
    ),
    recovery_cycle INTEGER NOT NULL DEFAULT 0 CHECK (recovery_cycle >= 0),
    evidence_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    decision TEXT NOT NULL DEFAULT 'PENDING' CHECK (
        decision IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED')
    ),
    decided_by_user TEXT,
    decision_surface TEXT NOT NULL DEFAULT '' CHECK (
        decision_surface IN ('', 'web', 'api', 'slack', 'system_ttl', 'auto_burnin')
    ),
    decision_notes TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ,
    decided_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, id),
    CHECK (
        decision IN ('PENDING', 'EXPIRED')
        OR (decided_by_user IS NOT NULL AND length(trim(decided_by_user)) > 0)
    ),
    FOREIGN KEY (org_id, repo_id) REFERENCES repositories(org_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (org_id, quarantine_record_id) REFERENCES quarantine_records(org_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (org_id, test_spec_id) REFERENCES test_specs(org_id, id) ON DELETE RESTRICT
);

-- At most one active PENDING approval request per (quarantine_record_id, request_type).
CREATE UNIQUE INDEX uq_approval_requests_pending_per_record_type
    ON approval_requests (org_id, quarantine_record_id, request_type)
    WHERE decision = 'PENDING';

-- Org-leading composite indexes for Approvals Inbox, per-record lookup, and TTL expiry sweep.
CREATE INDEX idx_approval_requests_org_decision_created
    ON approval_requests (org_id, decision, created_at DESC);

CREATE INDEX idx_approval_requests_org_repo_decision
    ON approval_requests (org_id, repo_id, decision, created_at DESC);

CREATE INDEX idx_approval_requests_org_record_created
    ON approval_requests (org_id, quarantine_record_id, created_at DESC);

CREATE INDEX idx_approval_requests_org_pending_expires
    ON approval_requests (org_id, expires_at)
    WHERE decision = 'PENDING' AND expires_at IS NOT NULL;

ALTER TABLE approval_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE approval_requests FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON approval_requests
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

-- Least-privilege grants for app_user (no DELETE to preserve approval audit trail — Invariant #10).
GRANT SELECT, INSERT, UPDATE ON TABLE approval_requests TO app_user;

-- 2. Partial org-leading index on test_run_results for fast cross-PR unquarantined failure noise lookup
-- without full-table scans (Invariants #5 & #25).
CREATE INDEX idx_test_run_results_org_spec_unquarantined_created
    ON test_run_results (org_id, test_spec_id, structural_hash, created_at DESC)
    WHERE effective_outcome = 'UNQUARANTINED_FAILURE' AND structural_hash IS NOT NULL;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS idx_test_run_results_org_spec_unquarantined_created;
DROP TABLE IF EXISTS approval_requests;
-- +goose StatementEnd
