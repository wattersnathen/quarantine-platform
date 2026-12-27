-- name: CreateArtifact :one
INSERT INTO artifacts (
    id,
    org_id,
    repo_id,
    test_run_id,
    object_key,
    name,
    filename,
    content_type,
    size_bytes,
    sha256_hex,
    status,
    created_by_actor
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'PENDING', $11)
RETURNING id, org_id, repo_id, test_run_id, test_run_result_id, object_key, name, filename, content_type, size_bytes, sha256_hex, status, created_by_actor, created_at, attached_at;

-- name: GetArtifactByID :one
SELECT id, org_id, repo_id, test_run_id, test_run_result_id, object_key, name, filename, content_type, size_bytes, sha256_hex, status, created_by_actor, created_at, attached_at
FROM artifacts
WHERE org_id = $1 AND id = $2;

-- name: AttachArtifactToResult :one
UPDATE artifacts
SET test_run_id = $4,
    test_run_result_id = $5,
    status = 'ATTACHED',
    attached_at = now()
WHERE org_id = $1
  AND id = $2
  AND repo_id = $3
  AND status = 'PENDING'
  AND test_run_result_id IS NULL
  AND (test_run_id IS NULL OR test_run_id = $4)
RETURNING id, org_id, repo_id, test_run_id, test_run_result_id, object_key, name, filename, content_type, size_bytes, sha256_hex, status, created_by_actor, created_at, attached_at;

-- name: ListArtifactsByResult :many
SELECT id, org_id, repo_id, test_run_id, test_run_result_id, object_key, name, filename, content_type, size_bytes, sha256_hex, status, created_by_actor, created_at, attached_at
FROM artifacts
WHERE org_id = $1 AND test_run_result_id = $2
ORDER BY created_at ASC;

-- name: ArtifactBelongsToQuarantineRecord :one
SELECT EXISTS (
    SELECT 1
    FROM artifacts a
    JOIN test_run_results trr
      ON trr.org_id = a.org_id AND trr.id = a.test_run_result_id
    JOIN test_specs ts_res
      ON ts_res.org_id = trr.org_id AND ts_res.id = trr.test_spec_id
    JOIN quarantine_records qr
      ON qr.org_id = a.org_id AND qr.id = $3
    JOIN test_specs ts_qr
      ON ts_qr.org_id = qr.org_id AND ts_qr.id = qr.test_spec_id
    WHERE a.org_id = $1
      AND a.id = $2
      AND (
          qr.test_spec_id = trr.test_spec_id
          OR (
              ts_qr.variant_key = '*'
              AND ts_qr.repo_id = ts_res.repo_id
              AND ts_qr.suite = ts_res.suite
              AND ts_qr.file_path = ts_res.file_path
              AND ts_qr.canonical_name = ts_res.canonical_name
          )
      )
)::boolean AS belongs;
