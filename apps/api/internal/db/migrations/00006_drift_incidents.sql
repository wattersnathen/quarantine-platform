-- +goose Up
-- +goose StatementBegin

-- 1. Add composite (org_id, id) uniqueness on failure_signatures and test_run_results
-- so drift_incidents can enforce strict composite tenant foreign keys (Invariant #1).
ALTER TABLE failure_signatures
    ADD CONSTRAINT uq_failure_signatures_org_id UNIQUE (org_id, id);

ALTER TABLE test_run_results
    ADD CONSTRAINT uq_test_run_results_org_id UNIQUE (org_id, id);

-- 2. Vector similarity index (pgvector HNSW cosine distance) + tenant/model filter index
-- on failure_signatures for Stage 2 semantic drift comparison.
CREATE INDEX idx_failure_signatures_org_record_model
    ON failure_signatures (org_id, quarantine_record_id, embedding_model)
    WHERE embedding_1536 IS NOT NULL;

CREATE INDEX idx_failure_signatures_embedding_hnsw
    ON failure_signatures
    USING hnsw (embedding_1536 vector_cosine_ops)
    WHERE embedding_1536 IS NOT NULL;

-- 3. drift_incidents: Stage 2 semantic drift triage & tenant-owned diagnosis workbench records.
-- Invariant #1: org_id + ENABLE/FORCE ROW LEVEL SECURITY.
-- Invariant #5: org_id-leading composite indexes.
-- Invariant #10: DELETE is omitted from app_user grants to preserve audit history.
-- Invariant #16: llm_verdict is strictly failure-signature similarity (never product-bug claims).
-- Invariant #24: UNIQUE (org_id, trigger_result_id) guarantees idempotent River worker writes.
CREATE TABLE drift_incidents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    repo_id UUID NOT NULL,
    quarantine_record_id UUID NOT NULL,
    test_spec_id UUID NOT NULL,
    trigger_result_id UUID NOT NULL,
    observed_hash TEXT NOT NULL,
    observed_error_type TEXT NOT NULL DEFAULT '',
    observed_normalized_message TEXT NOT NULL DEFAULT '',
    observed_stack_anchor JSONB NOT NULL DEFAULT '[]'::jsonb,
    observed_failed_locator TEXT NOT NULL DEFAULT '',
    closest_signature_id UUID,
    vector_similarity DOUBLE PRECISION CHECK (
        vector_similarity IS NULL OR (vector_similarity >= -1.0 AND vector_similarity <= 1.0)
    ),
    embedding_model TEXT,
    judge_model TEXT NOT NULL DEFAULT '',
    llm_verdict TEXT NOT NULL CHECK (
        llm_verdict IN ('SAME_FAILURE_SIGNATURE', 'NEW_FAILURE_SIGNATURE', 'UNCERTAIN')
    ),
    confidence DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (confidence >= 0.0 AND confidence <= 1.0),
    explanation TEXT NOT NULL DEFAULT '',
    diagnosis_status TEXT NOT NULL DEFAULT 'OPEN' CHECK (
        diagnosis_status IN ('OPEN', 'DIAGNOSING', 'RESOLVED', 'AUTO_ALIASED')
    ),
    assigned_actor TEXT NOT NULL DEFAULT '',
    resolution_action TEXT CHECK (
        resolution_action IS NULL OR resolution_action IN (
            'auto_aliased',
            'append_signature',
            'escalate_regression',
            'link_fix_pr'
        )
    ),
    resolution_notes TEXT NOT NULL DEFAULT '',
    fix_pr_url TEXT NOT NULL DEFAULT '',
    resolved_by_actor TEXT,
    resolved_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, id),
    UNIQUE (org_id, trigger_result_id),
    FOREIGN KEY (org_id, repo_id) REFERENCES repositories(org_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (org_id, quarantine_record_id) REFERENCES quarantine_records(org_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (org_id, test_spec_id) REFERENCES test_specs(org_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (org_id, trigger_result_id) REFERENCES test_run_results(org_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (org_id, closest_signature_id) REFERENCES failure_signatures(org_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_drift_incidents_org_status_created
    ON drift_incidents (org_id, diagnosis_status, created_at DESC);

CREATE INDEX idx_drift_incidents_org_record_created
    ON drift_incidents (org_id, quarantine_record_id, created_at DESC);

CREATE INDEX idx_drift_incidents_org_repo_status
    ON drift_incidents (org_id, repo_id, diagnosis_status, created_at DESC);

ALTER TABLE drift_incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE drift_incidents FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON drift_incidents
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

-- Least-privilege grants for app_user (no DELETE to preserve drift/audit history).
GRANT SELECT, INSERT, UPDATE ON TABLE drift_incidents TO app_user;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS drift_incidents;

DROP INDEX IF EXISTS idx_failure_signatures_embedding_hnsw;
DROP INDEX IF EXISTS idx_failure_signatures_org_record_model;

ALTER TABLE test_run_results
    DROP CONSTRAINT IF EXISTS uq_test_run_results_org_id;

ALTER TABLE failure_signatures
    DROP CONSTRAINT IF EXISTS uq_failure_signatures_org_id;
-- +goose StatementEnd
