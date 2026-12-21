-- +goose Up
-- Store structured describe_hierarchy and test_title alongside canonical_name so
-- manifest consumers never reconstruct test identity by splitting on " > ".

ALTER TABLE test_specs
    ADD COLUMN describe_hierarchy TEXT[] NOT NULL DEFAULT '{}'::text[],
    ADD COLUMN test_title TEXT NOT NULL DEFAULT '';

UPDATE test_specs
SET test_title = canonical_name
WHERE test_title = '';

-- +goose Down
ALTER TABLE test_specs
    DROP COLUMN IF EXISTS test_title,
    DROP COLUMN IF EXISTS describe_hierarchy;
