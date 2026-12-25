-- +goose Up
-- +goose StatementBegin

-- artifacts: Tenant-scoped object-storage metadata for uploaded Playwright traces,
-- screenshots, and diagnostic attachments.
-- Invariant #1: org_id + ENABLE/FORCE ROW LEVEL SECURITY.
-- Invariant #5: Every object_key is strictly prefixed with orgs/{org_id}/repos/{repo_id}/
--               and every secondary index leads with org_id.
-- Invariant #10: DELETE is intentionally omitted from app_user grants.
CREATE TABLE artifacts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    repo_id UUID NOT NULL,
    test_run_id UUID,
    test_run_result_id UUID,
    object_key TEXT NOT NULL CHECK (
        object_key LIKE 'orgs/' || org_id::text || '/repos/' || repo_id::text || '/%'
        AND position('..' in object_key) = 0
    ),
    name TEXT NOT NULL,
    filename TEXT NOT NULL,
    content_type TEXT NOT NULL,
    size_bytes BIGINT NOT NULL CHECK (size_bytes > 0 AND size_bytes <= 104857600),
    sha256_hex TEXT NOT NULL DEFAULT '' CHECK (
        sha256_hex = '' OR sha256_hex ~ '^[0-9a-f]{64}$'
    ),
    status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'ATTACHED')),
    created_by_actor TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    attached_at TIMESTAMPTZ,
    UNIQUE (org_id, id),
    UNIQUE (org_id, object_key),
    FOREIGN KEY (org_id, repo_id) REFERENCES repositories(org_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (org_id, test_run_id) REFERENCES test_runs(org_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (org_id, test_run_result_id) REFERENCES test_run_results(org_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_artifacts_org_repo_created
    ON artifacts (org_id, repo_id, created_at DESC);

CREATE INDEX idx_artifacts_org_run
    ON artifacts (org_id, test_run_id)
    WHERE test_run_id IS NOT NULL;

CREATE INDEX idx_artifacts_org_result
    ON artifacts (org_id, test_run_result_id)
    WHERE test_run_result_id IS NOT NULL;

ALTER TABLE artifacts ENABLE ROW LEVEL SECURITY;
ALTER TABLE artifacts FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON artifacts
    USING (org_id = current_app_org_id())
    WITH CHECK (org_id = current_app_org_id());

-- Least-privilege grants for non-superuser app_user (no DELETE to preserve audit history).
GRANT SELECT, INSERT, UPDATE ON TABLE artifacts TO app_user;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS artifacts;
-- +goose StatementEnd
