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

-- 3. Idempotent cutover backfill & mixed-rollout reconciliation function.
-- Because source tables enforce FORCE ROW LEVEL SECURITY, this function requires a role
-- with rolsuper or rolbypassrls (preventing silent 0-row backfills) and can be re-run
-- safely after rolling deployments or application rollbacks.
CREATE OR REPLACE FUNCTION reconcile_approval_requests()
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_can_bypass_rls BOOLEAN;
    v_reconciled BIGINT := 0;
    v_inserted BIGINT := 0;
    v_updated BIGINT := 0;
BEGIN
    SELECT (r.rolsuper OR r.rolbypassrls)
    INTO v_can_bypass_rls
    FROM pg_roles r
    WHERE r.rolname = current_user;

    IF NOT COALESCE(v_can_bypass_rls, false) THEN
        RAISE EXCEPTION 'reconcile_approval_requests requires a role with BYPASSRLS or superuser because source tables enforce FORCE ROW LEVEL SECURITY (current_user=%)', current_user;
    END IF;

    -- Step A: Reconcile any orphaned PENDING approval_requests whose parent quarantine_record
    -- already transitioned out of the matching proposed state (e.g., via an older server during
    -- a rolling deploy or rollback).
    UPDATE approval_requests ar
    SET decision = CASE
            WHEN ar.request_type = 'QUARANTINE_PROPOSAL'
                 AND qr.quarantined_at IS NOT NULL
                 AND qr.approved_by_user IS NOT NULL
                 AND length(trim(qr.approved_by_user)) > 0
                THEN 'APPROVED'
            ELSE 'EXPIRED'
        END,
        decided_by_user = CASE
            WHEN ar.request_type = 'QUARANTINE_PROPOSAL'
                 AND qr.quarantined_at IS NOT NULL
                 AND qr.approved_by_user IS NOT NULL
                 AND length(trim(qr.approved_by_user)) > 0
                THEN qr.approved_by_user
            ELSE ar.decided_by_user
        END,
        decision_surface = CASE
            WHEN ar.request_type = 'QUARANTINE_PROPOSAL'
                 AND qr.quarantined_at IS NOT NULL
                 AND qr.approved_by_user IS NOT NULL
                 AND length(trim(qr.approved_by_user)) > 0
                THEN 'api'
            ELSE 'system_ttl'
        END,
        decision_notes = CASE
            WHEN ar.request_type = 'QUARANTINE_PROPOSAL'
                 AND qr.quarantined_at IS NOT NULL
                 AND qr.approved_by_user IS NOT NULL
                 AND length(trim(qr.approved_by_user)) > 0
                THEN 'Reconciled from quarantine_records activation during rollout'
            ELSE 'Reconciled stale pending approval after state or recovery_cycle change'
        END,
        decided_at = COALESCE(qr.resolved_at, qr.quarantined_at, qr.updated_at, now()),
        updated_at = now()
    FROM quarantine_records qr
    WHERE ar.org_id = qr.org_id
      AND ar.quarantine_record_id = qr.id
      AND ar.decision = 'PENDING'
      AND (
          (ar.request_type = 'QUARANTINE_PROPOSAL' AND (qr.resolved_at IS NOT NULL OR qr.status <> 'PROPOSED_QUARANTINE'))
          OR (ar.request_type = 'UNQUARANTINE_PROPOSAL' AND (qr.resolved_at IS NOT NULL OR qr.status <> 'PROPOSED_UNQUARANTINE' OR qr.recovery_cycle <> ar.recovery_cycle))
      );
    GET DIAGNOSTICS v_updated = ROW_COUNT;

    -- Step B: Backfill PENDING approval_requests for already-outstanding PROPOSED_QUARANTINE
    -- and PROPOSED_UNQUARANTINE records present at deployment cutover.
    INSERT INTO approval_requests (
        org_id,
        repo_id,
        quarantine_record_id,
        test_spec_id,
        request_type,
        proposed_by_actor,
        proposed_by_actor_type,
        recovery_cycle,
        evidence_payload,
        expires_at
    )
    SELECT
        qr.org_id,
        ts.repo_id,
        qr.id,
        qr.test_spec_id,
        CASE
            WHEN qr.status = 'PROPOSED_QUARANTINE' THEN 'QUARANTINE_PROPOSAL'
            ELSE 'UNQUARANTINE_PROPOSAL'
        END AS request_type,
        COALESCE(NULLIF(trim(qr.created_by_actor), ''), 'system:backfill') AS proposed_by_actor,
        CASE
            WHEN qr.created_by_actor LIKE 'agent:%' THEN 'agent'
            WHEN qr.created_by_actor LIKE 'river:%' OR qr.created_by_actor = '' THEN 'system'
            ELSE 'user'
        END AS proposed_by_actor_type,
        qr.recovery_cycle,
        jsonb_build_object(
            'source', 'migration_00012_backfill',
            'reason_summary', qr.reason_summary,
            'recovery_cycle', qr.recovery_cycle
        ),
        CASE
            WHEN qr.status = 'PROPOSED_QUARANTINE' THEN qr.created_at + interval '72 hours'
            ELSE NULL
        END AS expires_at
    FROM quarantine_records qr
    JOIN test_specs ts
      ON ts.org_id = qr.org_id AND ts.id = qr.test_spec_id
    WHERE qr.resolved_at IS NULL
      AND qr.status IN ('PROPOSED_QUARANTINE', 'PROPOSED_UNQUARANTINE')
      AND NOT EXISTS (
          SELECT 1
          FROM approval_requests ar
          WHERE ar.org_id = qr.org_id
            AND ar.quarantine_record_id = qr.id
            AND ar.decision = 'PENDING'
            AND ar.request_type = CASE
                WHEN qr.status = 'PROPOSED_QUARANTINE' THEN 'QUARANTINE_PROPOSAL'
                ELSE 'UNQUARANTINE_PROPOSAL'
            END
      )
    ON CONFLICT DO NOTHING;
    GET DIAGNOSTICS v_inserted = ROW_COUNT;

    v_reconciled := v_updated + v_inserted;
    RETURN v_reconciled;
END;
$$;

REVOKE ALL ON FUNCTION reconcile_approval_requests() FROM PUBLIC;

SELECT reconcile_approval_requests();

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- Forward-only safety guard: refuse destructive rollback when durable approval audit records exist.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM approval_requests) THEN
        RAISE EXCEPTION 'Refusing destructive rollback of 00012: approval_requests contains durable approval records; export and archive approval history before rolling back this migration';
    END IF;
END;
$$;

DROP FUNCTION IF EXISTS reconcile_approval_requests();
DROP INDEX IF EXISTS idx_test_run_results_org_spec_unquarantined_created;
DROP TABLE IF EXISTS approval_requests;
-- +goose StatementEnd
