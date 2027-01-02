-- +goose Up
-- +goose StatementBegin

-- Track the declarative Stage 1 fingerprint rule revision ("fprv1:..." or "" for built-in defaults),
-- multi-revision validity set (`valid_revisions`), and bounded replayable raw failure evidence
-- (`raw_evidence`) on failure_signatures so:
--   1) active-hash matching restricts signatures strictly to revisions under which they are valid
--      (preventing obsolete custom rules from masking distinct failures after rule removal),
--   2) unchanged hashes retain multi-revision validity (including default-rule '' validity),
--   3) manual quarantines without test_run_results rows can still be migrated cleanly when rules
--      change or are cleared (Slice 9A, US-10).
ALTER TABLE failure_signatures
    ADD COLUMN IF NOT EXISTS rules_revision TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS valid_revisions TEXT[] NOT NULL DEFAULT ARRAY['']::text[],
    ADD COLUMN IF NOT EXISTS raw_evidence JSONB;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

ALTER TABLE failure_signatures
    DROP COLUMN IF EXISTS raw_evidence,
    DROP COLUMN IF EXISTS valid_revisions,
    DROP COLUMN IF EXISTS rules_revision;

-- +goose StatementEnd
