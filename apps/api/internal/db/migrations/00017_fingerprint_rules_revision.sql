-- +goose Up
-- +goose StatementBegin

-- Track the declarative Stage 1 fingerprint rule revision ("fprv1:..." or "" for built-in defaults)
-- under which each failure_signatures row was computed, enabling safe versioned fallback matching
-- and transactional signature migration when repos/orgs update RE2 message scrubbers or frame ignore
-- prefixes without causing false DRIFT_DETECTED alerts on active quarantines (Slice 9A, US-10).
ALTER TABLE failure_signatures
    ADD COLUMN IF NOT EXISTS rules_revision TEXT NOT NULL DEFAULT '';

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

ALTER TABLE failure_signatures
    DROP COLUMN IF EXISTS rules_revision;

-- +goose StatementEnd
