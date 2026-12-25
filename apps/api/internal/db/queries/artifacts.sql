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
